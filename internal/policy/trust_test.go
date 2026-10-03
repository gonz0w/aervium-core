// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"strings"
	"testing"
)

const trustUserARN = "arn:aws:iam::000000000001:user/team/Alice"

func resolveTrust(arn string) (string, bool) { return "user-one", arn == trustUserARN }
func trustText(principal string) string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + principal + `"}}}`
}
func TestTrustGrammarAndDecision(t *testing.T) {
	direct, err := ParseTrust(trustText(trustUserARN), "000000000001", resolveTrust)
	if err != nil {
		t.Fatal(err)
	}
	d, r, deny := TrustDecision(direct, "user-one", "")
	if !d || r || deny {
		t.Fatal("direct trust mismatch")
	}
	d, r, deny = TrustDecision(direct, "recreated-id", "")
	if d || r || deny {
		t.Fatal("old trust inherited")
	}
	root, err := ParseTrust(trustText("arn:aws:iam::000000000001:root"), "000000000001", resolveTrust)
	if err != nil {
		t.Fatal(err)
	}
	d, r, deny = TrustDecision(root, "any-user", "")
	if d || !r || deny {
		t.Fatal("root delegation mismatch")
	}
	condition := strings.Replace(trustText(trustUserARN), `"Principal":`, `"Condition":{"StringEquals":{"sts:ExternalId":["tenant-one","tenant-two"]}},"Principal":`, 1)
	conditional, err := ParseTrust(condition, "000000000001", resolveTrust)
	if err != nil {
		t.Fatal(err)
	}
	for _, external := range []string{"", "wrong", "tenant-one", "tenant-two"} {
		d, _, _ = TrustDecision(conditional, "user-one", external)
		if d != (external == "tenant-one" || external == "tenant-two") {
			t.Fatal("external ID match mismatch")
		}
	}
	denyDoc, err := ParseTrust(strings.Replace(trustText(trustUserARN), `"Allow"`, `"Deny"`, 1), "000000000001", resolveTrust)
	if err != nil {
		t.Fatal(err)
	}
	direct.Statements = append(direct.Statements, denyDoc.Statements...)
	d, r, deny = TrustDecision(direct, "user-one", "")
	if d || r || !deny {
		t.Fatal("trust deny did not dominate")
	}
	invalid := []string{
		strings.Replace(trustText(trustUserARN), trustUserARN, "*", 1),
		strings.Replace(trustText(trustUserARN), trustUserARN, "arn:aws:iam::000000000002:user/team/Alice", 1),
		strings.Replace(trustText(trustUserARN), trustUserARN, "arn:aws:iam::000000000001:user/unknown", 1),
		strings.Replace(trustText(trustUserARN), trustUserARN, "arn:aws:iam::000000000001:role/team/Alice", 1),
		strings.Replace(trustText(trustUserARN), `"AWS"`, `"Service"`, 1),
		strings.Replace(trustText(trustUserARN), `"AWS"`, `"Federated"`, 1),
		strings.Replace(trustText(trustUserARN), `"Principal":`, `"Resource":"*","Principal":`, 1),
		strings.Replace(trustText(trustUserARN), `"Principal":`, `"NotPrincipal":"*","Principal":`, 1),
		strings.Replace(trustText(trustUserARN), `"Allow"`, `null`, 1),
		strings.Replace(condition, `"StringEquals"`, `"StringLike"`, 1),
		strings.Replace(condition, `"sts:ExternalId"`, `"aws:SourceArn"`, 1),
		strings.Replace(condition, `"tenant-one"`, `null`, 1),
		strings.Replace(condition, `"Condition":`, `"Condition":{},"Condition":`, 1),
		strings.Replace(trustText(trustUserARN), `"sts:AssumeRole"`, `"sts:*"`, 1),
	}
	for _, text := range invalid {
		if _, err := ParseTrust(text, "000000000001", resolveTrust); err == nil {
			t.Fatalf("accepted unsupported trust: %s", text)
		}
	}
}
func TestExternalIDBounds(t *testing.T) {
	for _, v := range []string{"ab", "a_+=,.@:/-", strings.Repeat("a", 1224)} {
		if !ExternalID(v) {
			t.Fatal("valid external ID rejected")
		}
	}
	for _, v := range []string{"a", strings.Repeat("a", 1225), "a b", "ab*", "☃"} {
		if ExternalID(v) {
			t.Fatal("invalid external ID accepted")
		}
	}
}
func FuzzTrust(f *testing.F) {
	f.Add(trustText(trustUserARN))
	f.Add(`{"Statement":[]}`)
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 262144 {
			return
		}
		_, _ = ParseTrust(text, "000000000001", resolveTrust)
	})
}
