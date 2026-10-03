// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// IAM-ID-001/IAM-POLICY-001/002: validate the exact-resource grammar with an
// independent regular expression, then check policy admission and isolation.
func FuzzResourceARN(f *testing.F) {
	prefix := "arn:aws:iam::000000000001:"
	for _, value := range []string{
		userARN, prefix + "role/team/Reader", prefix + "user/a$b/Alice",
		prefix + "user/" + strings.Repeat("a", 64), prefix + "user/" + strings.Repeat("a", 65),
		prefix + "user/" + strings.Repeat("a", 510) + "/A",
		prefix + "user/" + strings.Repeat("a", 511) + "/A",
		prefix + "user/x?y/A", prefix + "user/${aws:username}/A",
		prefix + "user/", prefix + "root", prefix + "group/A",
		"arn:aws:iam::000000000002:user/A", "arn:aws-cn:iam::000000000001:user/A",
		prefix + "user/\x00/A", prefix + "user/é/A", prefix + "user/a\"b/A",
	} {
		f.Add(value)
	}
	grammar := regexp.MustCompile(`^arn:aws:iam::000000000001:(user|role)(/(?:[\x21-\x7e]*/)?)([A-Za-z0-9_+=,.@-]{1,64})$`)
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 2048 {
			t.Skip()
		}
		match := grammar.FindStringSubmatch(value)
		want := match != nil && len(match[2]) <= 512 && !strings.ContainsAny(match[2], "*?") && !strings.Contains(value, "${")
		if ResourceARN(value, account) != want {
			t.Fatal("IAM-ID-001: exact-resource grammar mismatch")
		}
		// JSON quoting must preserve printable path characters such as quotes.
		data, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": map[string]any{
			"Effect": "Allow", "Action": "iam:GetUser", "Resource": value,
		}})
		if err != nil {
			t.Fatal("synthetic policy encoding failed")
		}
		parsed, err := Parse(string(data), account)
		// Resource '*' is intentionally valid for policy admission, although it
		// is not an exact ARN. Other rejected strings must never grant access.
		if (err == nil) != (want || value == "*") {
			t.Fatal("IAM-POLICY-002: resource admission mismatch")
		}
		if !want {
			return
		}
		foreign := strings.Replace(value, account, "000000000002", 1)
		if ResourceARN(foreign, account) || !Decision([]Document{parsed}, "iam:GetUser", value) || Decision([]Document{parsed}, "iam:GetUser", foreign) || Decision([]Document{parsed}, "iam:GetUser", value+"x") {
			t.Fatal("IAM-POLICY-001: exact resource/account isolation failed")
		}
	})
}
