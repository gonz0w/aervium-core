// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"encoding/xml"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/bsdcloud-core/internal/identity"
	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

// M1-QUERY-001/M1-ERROR-001: caller text must round-trip as text, never create
// elements, attributes or extra response fields in IAM/STS success/error XML.
func FuzzXMLResponses(f *testing.F) {
	for _, value := range []string{"", "ordinary", `<injected attr="x">&</injected>`, "&lt;already-encoded&gt;", "'\"&<>]]>", "line\r\n\tbreak", "é雪😀", "\x00\xff\ufffe"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 4096 {
			t.Skip()
		}
		// The envelope unit boundary takes XML 1.0 text. Map arbitrary fuzz
		// bytes to that domain independently of encoding/xml; invalid Query and
		// model inputs are covered at their admission boundaries, not here.
		text := strings.Map(func(r rune) rune {
			if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xd7ff || r >= 0xe000 && r <= 0xfffd || r >= 0x10000 && r <= 0x10ffff {
				return r
			}
			return utf8.RuneError
		}, input)
		when := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
		const id = "synthetic-request-id"
		const iamNS = "https://iam.amazonaws.com/doc/2010-05-08/"
		const stsNS = "https://sts.amazonaws.com/doc/2011-06-15/"
		h := &Handler{}
		w := httptest.NewRecorder()
		h.writeIAM(w, id, "GetUser", identity.Result{User: &identity.User{Path: "p" + text, UserName: "n" + text, UserID: "u" + text, ARN: "a" + text, CreateDate: when}})
		assertXMLText(t, w, 200, iamNS, "GetUserResponse", map[string]string{
			"GetUserResult/User/Path": "p" + text, "GetUserResult/User/UserName": "n" + text,
			"GetUserResult/User/UserId": "u" + text, "GetUserResult/User/Arn": "a" + text,
			"GetUserResult/User/CreateDate": "2026-10-01T12:00:00Z", "ResponseMetadata/RequestId": id,
		})
		w = httptest.NewRecorder()
		h.writeIAM(w, id, "GetRole", identity.Result{Role: &identity.Role{Path: "/", RoleName: "synthetic-role", RoleID: "synthetic-role-id", ARN: "synthetic-role-arn", CreateDate: when, AssumeRolePolicyDocument: "d" + text, Description: &text, MaxSessionDuration: 3600}})
		assertXMLText(t, w, 200, iamNS, "GetRoleResponse", map[string]string{
			"GetRoleResult/Role/Path": "/", "GetRoleResult/Role/RoleName": "synthetic-role",
			"GetRoleResult/Role/RoleId": "synthetic-role-id", "GetRoleResult/Role/Arn": "synthetic-role-arn",
			"GetRoleResult/Role/CreateDate": "2026-10-01T12:00:00Z", "GetRoleResult/Role/AssumeRolePolicyDocument": "d" + text,
			"GetRoleResult/Role/Description": text, "GetRoleResult/Role/MaxSessionDuration": "3600", "ResponseMetadata/RequestId": id,
		})
		w = httptest.NewRecorder()
		h.writeIAM(w, id, "GetUserPolicy", identity.Result{UserName: "n" + text, PolicyName: "p" + text, PolicyDocument: "d" + text})
		assertXMLText(t, w, 200, iamNS, "GetUserPolicyResponse", map[string]string{
			"GetUserPolicyResult/UserName": "n" + text, "GetUserPolicyResult/PolicyName": "p" + text,
			"GetUserPolicyResult/PolicyDocument": "d" + text, "ResponseMetadata/RequestId": id,
		})
		w = httptest.NewRecorder()
		h.writeXML(w, id, 200, identityResponse{Namespace: stsNS, Result: identityResult{UserID: "u" + text, Account: "000000000001", ARN: "a" + text}, Metadata: metadata{RequestID: id}})
		assertXMLText(t, w, 200, stsNS, "GetCallerIdentityResponse", map[string]string{
			"GetCallerIdentityResult/UserId": "u" + text, "GetCallerIdentityResult/Account": "000000000001",
			"GetCallerIdentityResult/Arn": "a" + text, "ResponseMetadata/RequestId": id,
		})
		for _, service := range []string{"iam", "sts"} {
			h.config.Verifier.Service = service
			namespace := stsNS
			if service == "iam" {
				namespace = iamNS
			}
			for _, status := range []int{400, 503} {
				w = httptest.NewRecorder()
				h.writeError(w, id, &sigv4.Error{Code: "SyntheticError", Message: text, Status: status})
				kind := "Sender"
				if status == 503 {
					kind = "Receiver"
				}
				assertXMLText(t, w, status, namespace, "ErrorResponse", map[string]string{
					"Error/Type": kind, "Error/Code": "SyntheticError", "Error/Message": text, "RequestId": id,
				})
			}
		}
	})
}

// Inspect the entire token tree, rather than permissive struct decoding that
// could silently ignore injected sibling elements or duplicate fields.
func assertXMLText(t *testing.T, w *httptest.ResponseRecorder, status int, namespace, root string, fields map[string]string) {
	t.Helper()
	if w.Code != status || w.Header().Get("Content-Type") != "text/xml; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Amzn-Requestid") != "synthetic-request-id" {
		t.Fatal("M1-QUERY-001: response status/header mismatch")
	}
	allowed := map[string]bool{root: true}
	expected := make(map[string]string, len(fields))
	for path, value := range fields {
		path = root + "/" + path
		expected[path] = value
		for current := path; current != ""; {
			allowed[current] = true
			index := strings.LastIndexByte(current, '/')
			if index < 0 {
				break
			}
			current = current[:index]
		}
	}
	seen := make(map[string]bool)
	actual := make(map[string]string)
	var stack []string
	decoder := xml.NewDecoder(strings.NewReader(w.Body.String()))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("M1-QUERY-001: malformed response XML")
		}
		switch value := token.(type) {
		case xml.StartElement:
			stack = append(stack, value.Name.Local)
			path := strings.Join(stack, "/")
			if value.Name.Space != namespace || !allowed[path] || seen[path] {
				t.Fatal("M1-QUERY-001: unexpected namespace, field or duplicate element")
			}
			seen[path] = true
			for _, attr := range value.Attr {
				if path != root || attr.Name.Local != "xmlns" || attr.Name.Space != "" || attr.Value != namespace {
					t.Fatal("M1-QUERY-001: unexpected response attribute")
				}
			}
		case xml.EndElement:
			if len(stack) == 0 {
				t.Fatal("M1-QUERY-001: unbalanced response")
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			path := strings.Join(stack, "/")
			if _, ok := expected[path]; ok {
				actual[path] += string(value)
			} else if strings.TrimSpace(string(value)) != "" {
				t.Fatal("M1-QUERY-001: unexpected response text")
			}
		case xml.ProcInst:
			if value.Target != "xml" || len(seen) != 0 {
				t.Fatal("M1-QUERY-001: unexpected processing instruction")
			}
		default:
			t.Fatal("M1-QUERY-001: unexpected XML token")
		}
	}
	if len(stack) != 0 || len(seen) != len(allowed) {
		t.Fatal("M1-QUERY-001: missing response fields")
	}
	for path, want := range expected {
		if actual[path] != want {
			t.Fatal("M1-QUERY-001: escaped text did not round-trip")
		}
	}
}
