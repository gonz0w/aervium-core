// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"strings"
	"testing"
)

func syntheticError(namespace, kind, code, id string) string {
	return `<ErrorResponse xmlns="` + namespace + `"><Error><Type>` + kind + `</Type><Code>` + code + `</Code><Message>A &amp; B are invalid.</Message></Error><RequestId>` + id + `</RequestId></ErrorResponse>`
}

func TestXMLDeclaration(t *testing.T) {
	for _, declaration := range []string{
		`version="1.0"`, `version='1.0' encoding='UTF-8'`,
		`version="1.0" standalone="yes"`, `version="1.0" standalone="no"`,
		`version="1.0" encoding="utf-8" standalone="yes"`,
	} {
		if !validXMLDeclaration([]byte(declaration)) {
			t.Fatal("M1-ERROR-001: valid declaration rejected")
		}
	}
	for _, declaration := range []string{
		`version="1&#46;0"`, `version="1.0" encoding="UTF-16"`,
		`version="1.0" encoding="UTF-8" encoding="UTF-8"`,
		`version="1.0" standalone="yes" standalone="yes"`,
		`version="1.0" standalone="yes" encoding="UTF-8"`,
		`encoding="UTF-8" version="1.0"`, `version="1.0"><Extra/>`,
		strings.Repeat(" ", 257) + `version="1.0"`,
	} {
		if validXMLDeclaration([]byte(declaration)) {
			t.Fatal("M1-ERROR-001: invalid declaration accepted")
		}
	}
}

func TestQueryErrorEnvelope(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, service := range []string{"iam", "sts"} {
		body := syntheticError(queryNamespace(service), "Sender", "ValidationError", id)
		for _, valid := range []string{body, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + body, strings.Replace(body, "A &amp; B", "A <!--split--> &amp; B", 1), "\n" + body + "\n"} {
			if !queryErrorEnvelope([]byte(valid), service, 400, "ValidationError", id) {
				t.Fatal("M1-ERROR-001: valid sender envelope rejected")
			}
		}
		receiver := syntheticError(queryNamespace(service), "Receiver", "InternalFailure", id)
		if !queryErrorEnvelope([]byte(receiver), service, 503, "InternalFailure", id) {
			t.Fatal("M1-ERROR-001: valid receiver envelope rejected")
		}
	}
	if queryNamespace("unknown") != "" || validRequestID(strings.Repeat("g", 32)) || validRequestID("short") {
		t.Fatal("M1-ERROR-001: unsafe service or request ID accepted")
	}
}

func TestQueryErrorEnvelopeRejectsCorruption(t *testing.T) {
	id := strings.Repeat("a", 32)
	namespace := queryNamespace("iam")
	body := syntheticError(namespace, "Sender", "ValidationError", id)
	for _, tc := range []struct{ name, data string }{
		{"root", strings.ReplaceAll(body, "ErrorResponse", "WrongResponse")},
		{"namespace", strings.Replace(body, namespace, queryNamespace("sts"), 1)},
		{"missing-namespace", strings.Replace(body, ` xmlns="`+namespace+`"`, "", 1)},
		{"field-namespace", strings.Replace(body, "<Code>", `<Code xmlns="urn:foreign">`, 1)},
		{"wrong-code", strings.Replace(body, "ValidationError", "AccessDenied", 1)},
		{"wrong-type", strings.Replace(body, "Sender", "Receiver", 1)},
		{"missing-type", strings.Replace(body, "<Type>Sender</Type>", "", 1)},
		{"duplicate-type", strings.Replace(body, "<Type>Sender</Type>", "<Type>Sender</Type><Type>Sender</Type>", 1)},
		{"missing-code", strings.Replace(body, "<Code>ValidationError</Code>", "", 1)},
		{"duplicate-code", strings.Replace(body, "</Code>", "</Code><Code>ValidationError</Code>", 1)},
		{"missing-message", strings.Replace(body, "<Message>A &amp; B are invalid.</Message>", "", 1)},
		{"empty-message", strings.Replace(body, "A &amp; B are invalid.", " \n ", 1)},
		{"duplicate-message", strings.Replace(body, "</Message>", "</Message><Message>duplicate</Message>", 1)},
		{"oversized-message", strings.Replace(body, "A &amp; B are invalid.", strings.Repeat("x", 1025), 1)},
		{"missing-id", strings.Replace(body, "<RequestId>"+id+"</RequestId>", "", 1)},
		{"duplicate-id", strings.Replace(body, "</RequestId>", "</RequestId><RequestId>"+id+"</RequestId>", 1)},
		{"wrong-id", strings.Replace(body, id, strings.Repeat("b", 32), 1)},
		{"unknown-field", strings.Replace(body, "</Error>", "<Extra>unexpected</Extra></Error>", 1)},
		{"nested-field", strings.Replace(body, "A &amp; B are invalid.", "<Extra>unexpected</Extra>", 1)},
		{"duplicate-error", strings.Replace(body, "</Error>", "</Error><Error><Type>Sender</Type><Code>ValidationError</Code><Message>duplicate</Message></Error>", 1)},
		{"second-root", body + body},
		{"trailing-data", body + "unexpected"},
		{"unexpected-attribute", strings.Replace(body, "<Code>", `<Code extra="unexpected">`, 1)},
		{"duplicate-attribute", strings.Replace(body, "<Code>", `<Code xmlns="`+namespace+`" xmlns="`+namespace+`">`, 1)},
		{"doctype", "<!DOCTYPE ErrorResponse>" + body},
		{"processing-instruction", "<?unexpected test?>" + body},
		{"malformed-declaration", "<?xml bogus?>" + body},
		{"empty-declaration", "<?xml?>" + body},
		{"misplaced-declaration-whitespace", "\n<?xml version=\"1.0\"?>" + body},
		{"misplaced-declaration-comment", "<!--before--><?xml version=\"1.0\"?>" + body},
		{"missing-version", "<?xml encoding=\"UTF-8\"?>" + body},
		{"wrong-version", "<?xml version=\"1.1\"?>" + body},
		{"duplicate-version", "<?xml version=\"1.0\" version=\"1.0\"?>" + body},
		{"unknown-declaration-attribute", "<?xml version=\"1.0\" extra=\"unexpected\"?>" + body},
		{"invalid-standalone", "<?xml version=\"1.0\" standalone=\"maybe\"?>" + body},
		{"trailing-declaration", body + "<?xml version=\"1.0\"?>"},
		{"malformed", "<ErrorResponse>"},
		{"unescaped-message", strings.Replace(body, "&amp;", "&", 1)},
		{"oversized-body", strings.Repeat(" ", 64<<10) + body},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if queryErrorEnvelope([]byte(tc.data), "iam", 400, "ValidationError", id) {
				t.Fatal("M1-ERROR-001: corrupted envelope accepted")
			}
		})
	}
	for _, tc := range []struct {
		name, service, code, id string
		status                  int
	}{
		{"wrong-listener", "sts", "ValidationError", id, 400},
		{"unknown-listener", "unknown", "ValidationError", id, 400},
		{"wrong-expected-code", "iam", "InvalidAction", id, 400},
		{"empty-expected-code", "iam", "", id, 400},
		{"bad-request-id", "iam", "ValidationError", strings.Repeat("g", 32), 400},
		{"empty-request-id", "iam", "ValidationError", "", 400},
		{"success-status", "iam", "ValidationError", id, 200},
		{"invalid-status", "iam", "ValidationError", id, 600},
		{"receiver-status", "iam", "ValidationError", id, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if queryErrorEnvelope([]byte(body), tc.service, tc.status, tc.code, tc.id) {
				t.Fatal("M1-ERROR-001: inconsistent envelope expectation accepted")
			}
		})
	}
}

func FuzzQueryErrorEnvelope(f *testing.F) {
	id := strings.Repeat("a", 32)
	for _, service := range []string{"iam", "sts"} {
		f.Add(syntheticError(queryNamespace(service), "Sender", "ValidationError", id))
	}
	f.Add("<")
	f.Fuzz(func(t *testing.T, data string) {
		if !queryErrorEnvelope([]byte(data), "iam", 400, "ValidationError", id) {
			return
		}
		// Changing any independent expectation must invalidate an accepted body.
		if queryErrorEnvelope([]byte(data), "sts", 400, "ValidationError", id) ||
			queryErrorEnvelope([]byte(data), "iam", 400, "InvalidAction", id) ||
			queryErrorEnvelope([]byte(data), "iam", 500, "ValidationError", id) ||
			queryErrorEnvelope([]byte(data), "iam", 400, "ValidationError", strings.Repeat("b", 32)) {
			t.Fatal("M1-ERROR-001: envelope lost an independent expectation binding")
		}
	})
}
