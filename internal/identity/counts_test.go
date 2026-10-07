// SPDX-License-Identifier: BSD-3-Clause
package identity

import (
	"context"
	"io"
	"math"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

// M1-AUDIT-001: counts track successful lifecycle and expiry without side effects.
func TestDiagnosticCountsAndSessionAuditID(t *testing.T) {
	s, admin := setup(t)
	now := s.config.Clock()
	s.config.Clock = func() time.Time { return now }
	if got := s.Counts(); got != (Counts{Users: 1, AccessKeys: 1}) {
		t.Fatal("bootstrap counts wrong")
	}
	role := createRole(t, s, admin, "Reader", admin.ARN)
	session := assumeRole(t, s, admin, role, "synthetic-private-session-canary")
	c := credential(t, s, session.Credentials.AccessKeyID)
	var resourceID string
	if e := s.CallerIdentity(context.Background(), c.Principal, func(_ string, id string) bool { resourceID = id; return true }); e != nil || resourceID != role.RoleID {
		t.Fatal("session display name entered audit ID")
	}
	if got := s.Counts(); got != (Counts{Users: 1, Roles: 1, AccessKeys: 1, LiveSessions: 1, RetainedSessions: 1}) {
		t.Fatal("issued session counts wrong")
	}
	// At exact expiry it is no longer live, but reading diagnostics does not sweep.
	now = session.Credentials.Expiration
	if got := s.Counts(); got.LiveSessions != 0 || got.RetainedSessions != 1 {
		t.Fatal("expiry count or side effect wrong")
	}
	run(t, s, admin, "DeleteRole", params("RoleName", role.RoleName))
	if got := s.Counts(); got != (Counts{Users: 1, AccessKeys: 1}) {
		t.Fatal("deleted role sessions survived count")
	}
	_, e := s.Execute(context.Background(), admin, "CreateUser", params("UserName", "Rejected"), func(string, string) bool { return false })
	if e == nil || s.Counts().Users != 1 {
		t.Fatal("audit-refused mutation entered count")
	}
	user := run(t, s, admin, "CreateUser", params("UserName", "Counted")).User
	key := run(t, s, admin, "CreateAccessKey", params("UserName", user.UserName)).Key
	run(t, s, admin, "UpdateAccessKey", params("UserName", user.UserName, "AccessKeyId", key.AccessKeyID, "Status", "Inactive"))
	if got := s.Counts(); got.Users != 2 || got.AccessKeys != 2 {
		t.Fatal("stored key counts exclude disabled records")
	}
	run(t, s, admin, "DeleteAccessKey", params("UserName", user.UserName, "AccessKeyId", key.AccessKeyID))
	run(t, s, admin, "DeleteUser", params("UserName", user.UserName))
	if got := s.Counts(); got != (Counts{Users: 1, AccessKeys: 1}) {
		t.Fatal("public cleanup not reflected")
	}
}

// This is T2 component evidence using the same aggregate snapshot as /health.
// Public SDK preservation cannot observe sessions whose issuance was rejected.
func sessionCountFixture(t *testing.T) (*Store, sigv4.Principal, sigv4.Principal, *Role, *SessionResult) {
	t.Helper()
	s, admin := setup(t)
	user := run(t, s, admin, "CreateUser", params("UserName", "Issuer")).User
	key := run(t, s, admin, "CreateAccessKey", params("UserName", user.UserName)).Key
	issuer := credential(t, s, key.AccessKeyID).Principal
	role := run(t, s, admin, "CreateRole", params("RoleName", "Reader", "MaxSessionDuration", "7200", "AssumeRolePolicyDocument", trust(user.ARN))).Role
	held := assumeRole(t, s, issuer, role, "retained")
	if s.Counts() != (Counts{Users: 2, Roles: 1, AccessKeys: 2, LiveSessions: 1, RetainedSessions: 1}) {
		t.Fatal("successful fixture issuance did not enter diagnostics")
	}
	return s, admin, issuer, role, held
}

func requireRejectedSessionCounts(t *testing.T, s *Store, ctx context.Context, caller sigv4.Principal, input url.Values,
	code string, status int, want Counts, admit func(string, string) bool) {
	t.Helper()
	if got := s.Counts(); got != want {
		t.Fatalf("rejection fixture counts differ: %+v", got)
	}
	out, err := s.Execute(ctx, caller, "AssumeRole", input, admit)
	if err == nil || err.Code != code || err.Status != status || !reflect.DeepEqual(out, Result{}) {
		t.Fatal("rejected issuance returned a result or the wrong modeled error")
	}
	if got := s.Counts(); got != want {
		t.Fatalf("rejected issuance changed aggregate objects: %+v", got)
	}
}

// STS-SESSION-001 / IAM-ATOMIC-001: rejected inputs cannot allocate or sweep.
func TestRejectedSessionInputDiagnosticCounts(t *testing.T) {
	s, admin, issuer, role, held := sessionCountFixture(t)
	retained := credential(t, s, held.Credentials.AccessKeyID)
	now := s.config.Clock()
	s.config.Clock = func() time.Time { return now }
	expired := run(t, s, issuer, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "expires", "DurationSeconds", "900")).Session
	now = expired.Credentials.Expiration
	want := Counts{Users: 2, Roles: 1, AccessKeys: 2, LiveSessions: 1, RetainedSessions: 2}
	type rejection struct {
		name, field, value, code string
		status                   int
		omit, duplicate          bool
	}
	cases := []rejection{
		{name: "missing-arn", field: "RoleArn", omit: true},
		{name: "empty-arn", field: "RoleArn"},
		{name: "missing-name", field: "RoleSessionName", omit: true},
		{name: "empty-name", field: "RoleSessionName"},
		{name: "duplicate-name", field: "RoleSessionName", value: "duplicate", duplicate: true},
		{name: "unsupported-field", field: "SourceIdentity", value: "unsupported"},
	}
	for i, value := range []string{"a", strings.Repeat("a", 65), "bad name", "bad/name", "éé", "a\x00"} {
		cases = append(cases, rejection{name: "name-" + string(rune('A'+i)), field: "RoleSessionName", value: value})
	}
	for i, value := range []string{"", "a", strings.Repeat("x", 1225), "bad value", "bad!value", "éé", "a\x00"} {
		cases = append(cases, rejection{name: "external-" + string(rune('A'+i)), field: "ExternalId", value: value})
	}
	for i, value := range []string{"", "899", "7201", "43201", "0", "-1", "abc", "900.0", "900 ", "999999999999999999999"} {
		cases = append(cases, rejection{name: "duration-" + string(rune('A'+i)), field: "DurationSeconds", value: value})
	}
	for i, value := range []string{strings.Repeat("x", 19), strings.Repeat("x", 2049), issuer.ARN, "arn:aws:iam::999999999999:role/absent", "arn:aws-cn:iam::000000000001:role/absent", "arn:aws:iam::bad:role/absent"} {
		cases = append(cases, rejection{name: "arn-" + string(rune('A'+i)), field: "RoleArn", value: value})
	}
	for i, value := range []string{"arn:aws:iam::000000000001:role/a", "arn:aws:iam::000000000001:role/" + strings.Repeat("z", 64), "arn:aws:iam::000000000001:role/" + strings.Repeat("q", 510) + "/a"} {
		cases = append(cases, rejection{name: "absent-" + string(rune('A'+i)), field: "RoleArn", value: value, code: "NoSuchEntity", status: 404})
	}
	if len(cases) != 38 {
		t.Fatal("rejected input inventory changed")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := params("RoleArn", role.ARN, "RoleSessionName", "rejected", "DurationSeconds", "900")
			input.Set(tc.field, tc.value)
			if tc.omit {
				input.Del(tc.field)
			}
			if tc.duplicate {
				input.Add(tc.field, "second")
			}
			code, status := tc.code, tc.status
			if code == "" {
				code, status = "ValidationError", 400
			}
			requireRejectedSessionCounts(t, s, context.Background(), issuer, input, code, status, want, func(string, string) bool {
				t.Fatal("invalid or absent role input reached mutation admission")
				return false
			})
			if credential(t, s, held.Credentials.AccessKeyID) != retained {
				t.Fatal("input rejection changed retained credential fields")
			}
		})
	}
	// A real authorized issuance must reclaim only the expired record and add one.
	fresh := run(t, s, issuer, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "after-rejections", "DurationSeconds", "900")).Session
	if fresh == nil || fresh.Credentials.AccessKeyID == held.Credentials.AccessKeyID || fresh.Credentials.AccessKeyID == expired.Credentials.AccessKeyID ||
		!fresh.Credentials.Expiration.Equal(now.Add(900*time.Second)) || s.Counts() != (Counts{Users: 2, Roles: 1, AccessKeys: 2, LiveSessions: 2, RetainedSessions: 2}) {
		t.Fatal("authorized control did not reclaim and allocate exactly one session")
	}
	if _, ok := s.Lookup(context.Background(), expired.Credentials.AccessKeyID); ok {
		t.Fatal("authorized reclamation retained expired credentials")
	}
	for _, id := range []string{held.Credentials.AccessKeyID, fresh.Credentials.AccessKeyID} {
		c := credential(t, s, id)
		if !c.Active || c.Principal.RoleID != role.RoleID || s.CallerIdentity(context.Background(), c.Principal, func(string, string) bool { return true }) != nil {
			t.Fatal("positive control lost usable role-bound credentials")
		}
	}
	run(t, s, admin, "DeleteRole", params("RoleName", role.RoleName))
	if s.Counts() != (Counts{Users: 2, AccessKeys: 2}) {
		t.Fatal("role deletion retained hidden sessions")
	}
}

// STS-TRUST-001 / IAM-SIGV4-003: failed authority leaves live sessions intact.
func TestRejectedSessionAuthorizationDiagnosticCounts(t *testing.T) {
	for _, name := range []string{"root-without-allow", "other-user", "identity-deny", "trust-deny", "condition-missing", "condition-wrong", "condition-case-min", "condition-case-max", "boundary-deny-first", "boundary-deny-last", "role-chain", "inactive-key", "deleted-key", "recreated-user", "foreign-account"} {
		t.Run(name, func(t *testing.T) {
			s, admin, issuer, role, held := sessionCountFixture(t)
			retained := credential(t, s, held.Credentials.AccessKeyID)
			caller := issuer
			input := params("RoleArn", role.ARN, "RoleSessionName", "rejected", "DurationSeconds", "900")
			code, status := "AccessDenied", 403
			want := Counts{Users: 2, Roles: 1, AccessKeys: 2, LiveSessions: 1, RetainedSessions: 1}
			maximum := strings.Repeat("x", 1209) + "AZaz09_+=,.@:/z"
			conditional := `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + issuer.ARN + `"},"Condition":{"StringEquals":{"sts:ExternalId":["z_","` + maximum + `"]}}}`
			putTrust := func(text string) {
				run(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", role.RoleName, "PolicyDocument", text))
			}
			switch name {
			case "root-without-allow":
				putTrust(trust("arn:aws:iam::000000000001:root"))
			case "other-user":
				putTrust(trust(admin.ARN))
			case "identity-deny":
				run(t, s, admin, "PutUserPolicy", params("UserName", "Issuer", "PolicyName", "deny", "PolicyDocument", strings.Replace(allow("sts:AssumeRole", role.ARN), `"Allow"`, `"Deny"`, 1)))
			case "trust-deny":
				putTrust(strings.Replace(trust(issuer.ARN), `"Allow"`, `"Deny"`, 1))
			case "condition-missing", "condition-wrong", "condition-case-min", "condition-case-max":
				putTrust(`{"Version":"2012-10-17","Statement":` + conditional + `}`)
				switch name {
				case "condition-wrong":
					input.Set("ExternalId", "unmatched")
				case "condition-case-min":
					input.Set("ExternalId", "Z_")
				case "condition-case-max":
					input.Set("ExternalId", strings.Repeat("x", 1209)+"AZaz09_+=,.@:/Z")
				}
			case "boundary-deny-first", "boundary-deny-last":
				direct := `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + issuer.ARN + `"}}`
				deny := strings.Replace(conditional, `"Allow"`, `"Deny"`, 1)
				if name == "boundary-deny-first" {
					putTrust(`{"Version":"2012-10-17","Statement":[` + deny + `,` + direct + `]}`)
					input.Set("ExternalId", "z_")
				} else {
					putTrust(`{"Version":"2012-10-17","Statement":[` + direct + `,` + deny + `]}`)
					input.Set("ExternalId", maximum)
				}
			case "role-chain":
				caller = credential(t, s, held.Credentials.AccessKeyID).Principal
			case "inactive-key":
				run(t, s, admin, "UpdateAccessKey", params("UserName", "Issuer", "AccessKeyId", issuer.CredentialID, "Status", "Inactive"))
				code = "UnrecognizedClientException"
			case "deleted-key", "recreated-user":
				run(t, s, admin, "DeleteAccessKey", params("UserName", "Issuer", "AccessKeyId", issuer.CredentialID))
				if name == "deleted-key" {
					want.AccessKeys, code = 1, "UnrecognizedClientException"
				} else {
					run(t, s, admin, "DeleteUser", params("UserName", "Issuer"))
					user := run(t, s, admin, "CreateUser", params("UserName", "Issuer")).User
					key := run(t, s, admin, "CreateAccessKey", params("UserName", "Issuer")).Key
					if user.UserID == issuer.UserID {
						t.Fatal("recreated fixture reused immutable user ID")
					}
					caller = credential(t, s, key.AccessKeyID).Principal
				}
			case "foreign-account":
				caller.Account, code = "999999999999", "UnrecognizedClientException"
			}
			requireRejectedSessionCounts(t, s, context.Background(), caller, input, code, status, want, func(string, string) bool {
				t.Fatal("failed authority reached mutation admission")
				return false
			})
			// Trust/source-key changes do not revoke the existing role-bound session.
			if credential(t, s, held.Credentials.AccessKeyID) != retained || s.CallerIdentity(context.Background(), retained.Principal, func(string, string) bool { return true }) != nil {
				t.Fatal("authority rejection damaged retained session binding")
			}
		})
	}
}

// IAM-ATOMIC-001: entropy, cancellation and audit failures cannot leave records.
func TestRejectedSessionCommitDiagnosticCounts(t *testing.T) {
	for _, name := range []string{"random-key", "random-secret", "random-token", "credential-collision", "generation-exhausted", "canceled-before", "cancel-attempt", "refuse-attempt", "refuse-result", "panic-attempt", "panic-result", "nil-admission"} {
		t.Run(name, func(t *testing.T) {
			s, _, issuer, role, held := sessionCountFixture(t)
			bindings := map[string]sigv4.Credential{held.Credentials.AccessKeyID: credential(t, s, held.Credentials.AccessKeyID)}
			if name == "credential-collision" {
				// Allocate the known colliding key through the real positive path.
				s.config.Random = zeroReader{}
				held = assumeRole(t, s, issuer, role, "collision-control")
				bindings[held.Credentials.AccessKeyID] = credential(t, s, held.Credentials.AccessKeyID)
			}
			want := Counts{Users: 2, Roles: 1, AccessKeys: 2, LiveSessions: 1, RetainedSessions: 1}
			if name == "credential-collision" {
				want.LiveSessions, want.RetainedSessions = 2, 2
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			code, status := "InternalFailure", 500
			var stages, expected []string
			admit := func(stage, resource string) bool {
				stages = append(stages, stage)
				if resource != role.RoleID {
					t.Fatal("admission lost immutable role binding")
				}
				if name == "cancel-attempt" && stage == "attempt" {
					cancel()
				}
				if name == "panic-"+stage {
					panic("synthetic audit failure")
				}
				return name != "refuse-"+stage
			}
			switch name {
			case "random-key":
				s.config.Random = io.LimitReader(zeroReader{}, 0)
			case "random-secret":
				s.config.Random = io.LimitReader(zeroReader{}, 10)
			case "random-token":
				s.config.Random = io.LimitReader(zeroReader{}, 40)
			case "generation-exhausted":
				s.generation = math.MaxUint64
			case "canceled-before":
				cancel()
				code, status = "RequestExpired", 400
			case "cancel-attempt":
				code, status, expected = "RequestExpired", 400, []string{"attempt"}
			case "refuse-attempt", "panic-attempt":
				expected = []string{"attempt"}
			case "refuse-result", "panic-result":
				expected = []string{"attempt", "result"}
			case "nil-admission":
				admit = nil
			}
			requireRejectedSessionCounts(t, s, ctx, issuer, params("RoleArn", role.ARN, "RoleSessionName", "rejected", "DurationSeconds", "900"), code, status, want, admit)
			if !reflect.DeepEqual(stages, expected) {
				t.Fatal("failure occurred outside the intended admission stage")
			}
			for id, known := range bindings {
				if credential(t, s, id) != known || s.CallerIdentity(context.Background(), known.Principal, func(string, string) bool { return true }) != nil {
					t.Fatal("commit failure changed retained credential binding")
				}
			}
		})
	}
}
