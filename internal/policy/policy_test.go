// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"strings"
	"testing"
)

const account = "000000000001"
const userARN = "arn:aws:iam::000000000001:user/team/Alice"

func doc(effect, action, resource string) string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"` + effect + `","Action":"` + action + `","Resource":"` + resource + `"}}`
}

// IAM-POLICY-001: exact matching, supported wildcards, union and deny precedence.
func TestDecision(t *testing.T) {
	for _, tc := range []struct {
		name, action, resource string
		docs                   []string
		want                   bool
	}{
		{"implicit-deny", "iam:GetUser", userARN, nil, false},
		{"exact", "iam:GetUser", userARN, []string{doc("Allow", "IaM:gEtUsEr", userARN)}, true},
		{"other-resource", "iam:GetUser", "arn:aws:iam::000000000001:user/team/alice", []string{doc("Allow", "iam:GetUser", userARN)}, false},
		{"other-account", "iam:GetUser", "arn:aws:iam::000000000002:user/team/Alice", []string{doc("Allow", "iam:GetUser", userARN)}, false},
		{"service-wildcard", "iam:DeleteUser", userARN, []string{doc("Allow", "iam:*", "*")}, true},
		{"service-mismatch", "sts:AssumeRole", userARN, []string{doc("Allow", "iam:*", "*")}, false},
		{"union", "iam:GetUser", userARN, []string{doc("Allow", "iam:ListUsers", "*"), doc("Allow", "iam:GetUser", userARN)}, true},
		{"deny-dominates", "iam:GetUser", userARN, []string{doc("Deny", "iam:GetUser", userARN), doc("Allow", "*", "*")}, false},
		{"deny-last", "iam:GetUser", userARN, []string{doc("Allow", "*", "*"), doc("Deny", "iam:*", "*")}, false},
		{"list-needs-star", "iam:ListUsers", "*", []string{doc("Allow", "iam:ListUsers", userARN)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var parsed []Document
			for _, text := range tc.docs {
				d, err := Parse(text, account)
				if err != nil {
					t.Fatal(err)
				}
				parsed = append(parsed, d)
			}
			if Decision(parsed, tc.action, tc.resource) != tc.want {
				t.Fatal("incorrect authorization decision")
			}
		})
	}
}

// IAM-POLICY-002: unsupported or ambiguous forms never become stored policies.
func TestStrictGrammar(t *testing.T) {
	good := doc("Allow", "iam:GetUser", userARN)
	for _, text := range []string{good, `{"Version":"2012-10-17","Id":"x","Statement":[{"Sid":"one","Effect":"Allow","Action":["iam:GetUser","sts:*"],"Resource":["*","` + userARN + `"]}]}`} {
		if _, err := Parse(text, account); err != nil {
			t.Fatal(err)
		}
	}
	bad := []string{
		"null", "{}", "[]", good + " {}", strings.Replace(good, `"Version":`, `"Version":"2012-10-17","Version":`, 1),
		strings.Replace(good, `"Version"`, `"version"`, 1), strings.Replace(good, "2012-10-17", "2008-10-17", 1),
		strings.Replace(good, `"Effect":`, `"Effect":"Deny","Effect":`, 1), strings.Replace(good, `"Action":`, `"NotAction":`, 1),
		strings.Replace(good, `"Resource":`, `"NotResource":`, 1), strings.Replace(good, `"Statement":{`, `"Statement":{"Condition":{},`, 1),
		strings.Replace(good, `"Statement":{`, `"Statement":{"Principal":{"AWS":"*"},`, 1),
		strings.Replace(good, "iam:GetUser", "iam:Get*", 1), strings.Replace(good, "iam:GetUser", "s3:*", 1),
		strings.Replace(good, userARN, "arn:aws:iam::000000000002:user/team/Alice", 1), strings.Replace(good, userARN, "arn:aws:iam::000000000001:user/*", 1),
		strings.Replace(good, userARN, "arn:aws:iam::000000000001:user/${aws:username}", 1),
		`{"Version":"2012-10-17","Statement":[]}`, strings.Replace(good, `"iam:GetUser"`, `[]`, 1), strings.Replace(good, `"iam:GetUser"`, `[null]`, 1),
		strings.Replace(good, `"Statement":{`, `"Id":null,"Statement":{`, 1), strings.Replace(good, `"Statement":{`, `"Statement":{"Sid":null,`, 1),
		strings.Replace(good, `"Resource":"`+userARN+`"`, `"Resource":null`, 1), string([]byte{0xff}), strings.Replace(good, "Alice", "😀", 1),
	}
	for i, text := range bad {
		if _, err := Parse(text, account); err == nil {
			t.Errorf("accepted invalid case %d", i)
		}
	}
	entry := `{"Effect":"Allow","Action":"*","Resource":"*"}`
	for _, count := range []int{64, 65} {
		text := `{"Version":"2012-10-17","Statement":[` + strings.TrimSuffix(strings.Repeat(entry+",", count), ",") + `]}`
		_, err := Parse(text, account)
		if (err == nil) != (count == 64) {
			t.Fatal("statement cap incorrect")
		}
	}
}
func TestARNGrammar(t *testing.T) {
	for _, arn := range []string{userARN, "arn:aws:iam::000000000001:role/team/Role", "arn:aws:iam::000000000001:user/a$b/User"} {
		if !ResourceARN(arn, account) {
			t.Fatal("valid exact ARN rejected")
		}
	}
	for _, arn := range []string{"arn:aws:iam::000000000001:root", "arn:aws:iam::000000000001:group/G", "arn:aws:sts::000000000001:assumed-role/R/S", "arn:aws-cn:iam::000000000001:user/A", "arn:aws:iam::000000000001:user/", "arn:aws:iam::000000000001:user/x?y/A"} {
		if ResourceARN(arn, account) {
			t.Fatal("invalid ARN accepted")
		}
	}
}
func FuzzPolicy(f *testing.F) {
	for _, text := range []string{doc("Allow", "iam:GetUser", userARN), "{}", "null", `{"Statement":[]}`} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 131072 {
			t.Skip()
		}
		_, _ = Parse(text, account)
	})
}
