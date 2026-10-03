// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/identity"
	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

// M1-QUERY-001, M1-AUDIT-001: a independently signed IAM wire request uses state.
func TestIAMUsesIndependentSignatureAndRedactsAudit(t *testing.T) {
	f := load(t)
	item := f.Vectors[5]
	when, _ := time.Parse(time.RFC3339, f.Date)
	state, err := identity.New(identity.Config{Account: "000000000001", Clock: func() time.Time { return when }, Random: rand.Reader, BootstrapUserID: "fixture-bootstrap-id", BootstrapKeyID: f.KeyID, BootstrapSecret: f.Secret})
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	h, err := New(Config{Audit: &audit, Identity: state, Verifier: sigv4.Verifier{Account: "000000000001", Region: "us-east-1", Service: "iam", Host: request(t, item).Host, Clock: func() time.Time { return when }, Lookup: state.Lookup}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(t, item))
	if w.Code != 200 {
		t.Fatalf("IAM failed %d", w.Code)
	}
	var value struct {
		XMLName xml.Name
		User    identity.User `xml:"GetUserResult>User"`
		ID      string        `xml:"ResponseMetadata>RequestId"`
	}
	if err := xml.Unmarshal(w.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if value.XMLName.Local != "GetUserResponse" || value.XMLName.Space != "https://iam.amazonaws.com/doc/2010-05-08/" || value.User.UserName != "bootstrap" || value.User.UserID != "fixture-bootstrap-id" || value.ID != w.Header().Get("X-Amzn-Requestid") {
		t.Fatal("modeled IAM response mismatch")
	}
	var event auditEvent
	if json.Unmarshal(bytes.TrimSpace(audit.Bytes()), &event) != nil || event.ResourceID != "fixture-bootstrap-id" {
		t.Fatal("stable audit target missing")
	}
	if strings.Contains(audit.String(), f.Secret) || strings.Contains(audit.String(), f.KeyID) || strings.Contains(audit.String(), item.Body) {
		t.Fatal("audit leaked request data")
	}
}

func TestModeledIAMListAndEmptyResponses(t *testing.T) {
	h, _ := New(Config{Audit: io.Discard, Verifier: sigv4.Verifier{Account: "000000000001", Region: "us-east-1", Service: "iam", Host: "fixture.test", Clock: time.Now, Lookup: func(context.Context, string) (sigv4.Credential, bool) { return sigv4.Credential{}, false }}})
	for _, action := range []string{"ListUsers", "ListAccessKeys", "ListUserPolicies", "ListRoles", "ListRolePolicies", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "DeleteRolePolicy", "DeleteUser", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "DeleteUserPolicy"} {
		w := httptest.NewRecorder()
		h.writeIAM(w, "correlation", action, identity.Result{})
		var root struct{ XMLName xml.Name }
		if err := xml.Unmarshal(w.Body.Bytes(), &root); err != nil {
			t.Fatal(err)
		}
		if root.XMLName.Local != action+"Response" || !strings.Contains(w.Body.String(), "<ResponseMetadata><RequestId>correlation</RequestId>") {
			t.Fatal("missing modeled metadata")
		}
		isList := strings.HasPrefix(action, "List")
		if isList != strings.Contains(w.Body.String(), "<"+action+"Result>") {
			t.Fatal("incorrect empty result envelope")
		}
		if isList && !strings.Contains(w.Body.String(), "<IsTruncated>false</IsTruncated>") {
			t.Fatal("empty list did not end pagination")
		}
	}
}

// M1-QUERY-001/M1-AUDIT-001: issued credentials belong only in the modeled response.
func TestAssumeRoleEnvelopeAndAuditRedaction(t *testing.T) {
	var audit bytes.Buffer
	h, _ := New(Config{Audit: &audit, Verifier: sigv4.Verifier{Account: "000000000001", Region: "us-east-1", Service: "sts", Host: "fixture.test", Clock: time.Now, Lookup: func(context.Context, string) (sigv4.Credential, bool) { return sigv4.Credential{}, false }}})
	session := identity.SessionResult{Credentials: identity.SessionCredentials{AccessKeyID: "synthetic-issued-key", Secret: "synthetic-issued-secret", Token: "synthetic-issued-token", Expiration: time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)}, User: identity.AssumedRoleUser{ARN: "arn:aws:sts::000000000001:assumed-role/Reader/example", ID: "synthetic-role-id:example"}}
	w := httptest.NewRecorder()
	h.writeXML(w, "correlation", 200, assumeResponse{Namespace: "https://sts.amazonaws.com/doc/2011-06-15/", Result: &session, Metadata: metadata{RequestID: "correlation"}})
	var decoded struct {
		XMLName xml.Name
		Result  identity.SessionResult `xml:"AssumeRoleResult"`
		ID      string                 `xml:"ResponseMetadata>RequestId"`
	}
	if xml.Unmarshal(w.Body.Bytes(), &decoded) != nil || decoded.XMLName.Local != "AssumeRoleResponse" || decoded.XMLName.Space != "https://sts.amazonaws.com/doc/2011-06-15/" || decoded.Result != session || decoded.ID != "correlation" || !strings.Contains(w.Body.String(), "<PackedPolicySize>0</PackedPolicySize>") || strings.Contains(w.Body.String(), "SessionTokenUtilization") {
		t.Fatal("issued-session envelope mismatch")
	}
	principal := sigv4.Principal{RoleID: "synthetic-role-id", CredentialID: session.Credentials.AccessKeyID, Account: "000000000001", UserID: session.User.ID, ARN: session.User.ARN}
	if !h.recordPhase("correlation", "AssumeRole", principal, "", "result", "synthetic-role-id", time.Now()) {
		t.Fatal("audit rejected")
	}
	for _, value := range []string{session.Credentials.AccessKeyID, session.Credentials.Secret, session.Credentials.Token} {
		if strings.Contains(audit.String(), value) {
			t.Fatal("session audit disclosed credential")
		}
	}
}
