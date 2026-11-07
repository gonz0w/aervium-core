// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// Model character count, separate from aggregate non-whitespace policy quota.
const policyDocumentMax = 131072

// Optional Id metadata and outer whitespace preserve the original allowance.
// JSON escapes are ASCII input even when their decoded metadata is non-Latin-1.
func policyDocuments(read string) (valid, invalid []string, ok bool) {
	var root map[string]json.RawMessage
	if !utf8.ValidString(read) || !strings.HasPrefix(read, "{") || json.Unmarshal([]byte(read), &root) != nil || root == nil {
		return nil, nil, false
	}
	if _, exists := root["Id"]; exists || utf8.RuneCountInString(read) > policyDocumentMax {
		return nil, nil, false
	}
	withID := func(id string) string { return `{"Id":"` + id + `",` + read[1:] }
	latin := "\t\r\n " + withID(" ~\x7f\u0080éÿ<>&") + "\r\n\t"
	escaped := withID(`\u0100\ud83d\ude00`)
	if utf8.RuneCountInString(latin) > policyDocumentMax || utf8.RuneCountInString(escaped) > policyDocumentMax {
		return nil, nil, false
	}
	valid = []string{
		latin,
		escaped,
		strings.Repeat(" ", policyDocumentMax-utf8.RuneCountInString(latin)) + latin,
	}
	invalid = []string{
		"0", "\v" + read, "\x1f" + read, "\x00" + read,
		withID("Ā"), withID("😀"),
		strings.Repeat(" ", policyDocumentMax+1-utf8.RuneCountInString(read)) + read,
	}
	return valid, invalid, true
}
