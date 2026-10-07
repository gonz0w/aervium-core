// SPDX-License-Identifier: BSD-3-Clause
package identity

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

func trust(arn string) string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + arn + `"}}}`
}
func createRole(t testing.TB, s *Store, admin sigv4.Principal, name, principal string) *Role {
	t.Helper()
	return run(t, s, admin, "CreateRole", params("RoleName", name, "AssumeRolePolicyDocument", trust(principal))).Role
}
func assumeRole(t testing.TB, s *Store, p sigv4.Principal, role *Role, session string) *SessionResult {
	t.Helper()
	return run(t, s, p, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", session)).Session
}
func credential(t testing.TB, s *Store, id string) sigv4.Credential {
	t.Helper()
	c, ok := s.Lookup(context.Background(), id)
	if !ok {
		t.Fatal("credential missing")
	}
	return c
}

// IAM-ROLE-001: all role operations, defaults, encoded fields, conflicts and pages.
func TestRoleLifecycle(t *testing.T) {
	s, admin := setup(t)
	text := trust(admin.ARN)
	role := run(t, s, admin, "CreateRole", params("RoleName", "Reader", "Path", "/team/", "Description", "reader role", "MaxSessionDuration", "7200", "AssumeRolePolicyDocument", text)).Role
	decoded, err := url.QueryUnescape(role.AssumeRolePolicyDocument)
	if err != nil || decoded != text || role.ARN != "arn:aws:iam::000000000001:role/team/Reader" || role.RoleID == "" || role.Description == nil || *role.Description != "reader role" || role.MaxSessionDuration != 7200 || role.CreateDate.IsZero() {
		t.Fatal("role model mismatch")
	}
	if run(t, s, admin, "GetRole", params("RoleName", "rEaDeR")).Role.RoleID != role.RoleID {
		t.Fatal("role identity changed")
	}
	wantError(t, s, admin, "CreateRole", params("RoleName", "READER", "AssumeRolePolicyDocument", text), "EntityAlreadyExists")
	wantError(t, s, admin, "GetRole", params("RoleName", "missing"), "NoSuchEntity")
	other := createRole(t, s, admin, "Writer", admin.ARN)
	if other.Path != "/" || other.MaxSessionDuration != 3600 || other.Description != nil {
		t.Fatal("role defaults mismatch")
	}
	page := run(t, s, admin, "ListRoles", params("MaxItems", "1"))
	if len(page.Roles) != 1 || !page.IsTruncated {
		t.Fatal("role first page")
	}
	next := run(t, s, admin, "ListRoles", params("Marker", page.Marker))
	if len(next.Roles) != 1 || next.IsTruncated {
		t.Fatal("role final page")
	}
	wantError(t, s, admin, "ListRoles", params("PathPrefix", "/team/", "Marker", page.Marker), "ValidationError")
	filtered := run(t, s, admin, "ListRoles", params("PathPrefix", "/team/"))
	if len(filtered.Roles) != 1 || filtered.Roles[0].RoleID != role.RoleID {
		t.Fatal("role filter")
	}
	for _, n := range []string{"a", "b"} {
		run(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", n, "PolicyDocument", allow("iam:GetRole", role.ARN)))
	}
	pp := run(t, s, admin, "ListRolePolicies", params("RoleName", "Reader", "MaxItems", "1"))
	if len(pp.PolicyNames) != 1 || !pp.IsTruncated {
		t.Fatal("policy page")
	}
	if run(t, s, admin, "ListRolePolicies", params("RoleName", "Reader", "Marker", pp.Marker)).IsTruncated {
		t.Fatal("policy final page")
	}
	wantError(t, s, admin, "ListRolePolicies", params("RoleName", "Writer", "Marker", pp.Marker), "ValidationError")
	wantError(t, s, admin, "ListRolePolicies", params("RoleName", "Reader", "Marker", page.Marker), "ValidationError")
	got := run(t, s, admin, "GetRolePolicy", params("RoleName", "Reader", "PolicyName", "a"))
	decoded, _ = url.QueryUnescape(got.PolicyDocument)
	if got.RoleName != "Reader" || decoded != allow("iam:GetRole", role.ARN) {
		t.Fatal("policy text mismatch")
	}
	wantError(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", "a", "PolicyDocument", `{"Statement":[]}`), "MalformedPolicyDocument")
	if run(t, s, admin, "GetRolePolicy", params("RoleName", "Reader", "PolicyName", "a")).PolicyDocument != got.PolicyDocument {
		t.Fatal("failed put changed policy")
	}
	wantError(t, s, admin, "DeleteRole", params("RoleName", "Reader"), "DeleteConflict")
	wantError(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", "Reader", "PolicyDocument", trust("*")), "MalformedPolicyDocument")
	if run(t, s, admin, "GetRole", params("RoleName", "Reader")).Role.AssumeRolePolicyDocument != role.AssumeRolePolicyDocument {
		t.Fatal("bad trust replaced old policy")
	}
	for _, n := range []string{"a", "b"} {
		run(t, s, admin, "DeleteRolePolicy", params("RoleName", "Reader", "PolicyName", n))
	}
	wantError(t, s, admin, "GetRolePolicy", params("RoleName", "Reader", "PolicyName", "a"), "NoSuchEntity")
	wantError(t, s, admin, "DeleteRolePolicy", params("RoleName", "Reader", "PolicyName", "a"), "NoSuchEntity")
	run(t, s, admin, "DeleteRole", params("RoleName", "Reader"))
	wantError(t, s, admin, "DeleteRole", params("RoleName", "Reader"), "NoSuchEntity")
	recreated := run(t, s, admin, "CreateRole", params("RoleName", "Reader", "Path", "/team/", "AssumeRolePolicyDocument", text)).Role
	if recreated.RoleID == role.RoleID || recreated.ARN != role.ARN {
		t.Fatal("recreated role identity reused")
	}
}

// STS-TRUST-001: direct vs delegated trust, deny precedence and immutable bindings.
func TestTrustAuthorization(t *testing.T) {
	s, admin := setup(t)
	user := run(t, s, admin, "CreateUser", params("UserName", "Alice")).User
	key := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	alice := credential(t, s, key.AccessKeyID).Principal
	role := createRole(t, s, admin, "Reader", user.ARN)
	assumeRole(t, s, alice, role, "direct-user") // no identity-policy allow
	root := trust("arn:aws:iam::000000000001:root")
	run(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", role.RoleName, "PolicyDocument", root))
	v := params("RoleArn", role.ARN, "RoleSessionName", "root-user")
	wantError(t, s, alice, "AssumeRole", v, "AccessDenied")
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "assume", "PolicyDocument", allow("sts:AssumeRole", role.ARN)))
	assumeRole(t, s, alice, role, "root-user")
	deny := strings.Replace(allow("sts:AssumeRole", role.ARN), `"Allow"`, `"Deny"`, 1)
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "deny", "PolicyDocument", deny))
	run(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", role.RoleName, "PolicyDocument", trust(user.ARN)))
	wantError(t, s, alice, "AssumeRole", v, "AccessDenied")
	run(t, s, admin, "DeleteUserPolicy", params("UserName", "Alice", "PolicyName", "deny"))
	run(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", role.RoleName, "PolicyDocument", strings.Replace(trust(user.ARN), `"Allow"`, `"Deny"`, 1)))
	wantError(t, s, alice, "AssumeRole", v, "AccessDenied")
	condition := strings.Replace(trust(user.ARN), `"Principal":`, `"Condition":{"StringEquals":{"sts:ExternalId":"tenant-one"}},"Principal":`, 1)
	run(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", role.RoleName, "PolicyDocument", condition))
	wantError(t, s, alice, "AssumeRole", v, "AccessDenied")
	v.Set("ExternalId", "wrong")
	wantError(t, s, alice, "AssumeRole", v, "AccessDenied")
	v.Set("ExternalId", "tenant-one")
	run(t, s, alice, "AssumeRole", v)
	run(t, s, admin, "DeleteUserPolicy", params("UserName", "Alice", "PolicyName", "assume"))
	run(t, s, admin, "DeleteAccessKey", params("UserName", "Alice", "AccessKeyId", key.AccessKeyID))
	run(t, s, admin, "DeleteUser", params("UserName", "Alice"))
	recreated := run(t, s, admin, "CreateUser", params("UserName", "Alice")).User
	if recreated.UserID == user.UserID {
		t.Fatal("user ID reused")
	}
	newKey := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	newAlice := credential(t, s, newKey.AccessKeyID).Principal
	wantError(t, s, newAlice, "AssumeRole", v, "AccessDenied")
	run(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", role.RoleName, "PolicyDocument", condition))
	run(t, s, newAlice, "AssumeRole", v)
}

// STS-SESSION-001: issuance, expiry, policy changes and role deletion/recreation.
func TestSessionLifecycle(t *testing.T) {
	s, admin := setup(t)
	now := s.config.Clock()
	s.config.Clock = func() time.Time { return now }
	role := createRole(t, s, admin, "Reader", admin.ARN)
	first := assumeRole(t, s, admin, role, "session-one")
	second := assumeRole(t, s, admin, role, "session-one")
	if first.Credentials.AccessKeyID == second.Credentials.AccessKeyID || first.Credentials.Token == second.Credentials.Token || first.User != second.User || len(first.Credentials.Secret) != 40 || len(first.Credentials.Token) < 40 || first.PackedPolicySize != 0 || first.Credentials.Expiration.Sub(now) != time.Hour {
		t.Fatal("session allocation/model mismatch")
	}
	c := credential(t, s, first.Credentials.AccessKeyID)
	if !c.Temporary || c.TokenHash == [32]byte{} || c.Principal.ARN != first.User.ARN || c.Principal.UserID != first.User.ID || c.Principal.RoleID != role.RoleID {
		t.Fatal("session binding mismatch")
	}
	if err := s.CallerIdentity(context.Background(), c.Principal, func(string, string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	wantError(t, s, c.Principal, "GetRole", params("RoleName", role.RoleName), "AccessDenied")
	run(t, s, admin, "PutRolePolicy", params("RoleName", role.RoleName, "PolicyName", "read", "PolicyDocument", allow("iam:GetRole", role.ARN)))
	run(t, s, c.Principal, "GetRole", params("RoleName", role.RoleName))
	run(t, s, admin, "PutRolePolicy", params("RoleName", role.RoleName, "PolicyName", "read", "PolicyDocument", strings.Replace(allow("iam:GetRole", role.ARN), `"Allow"`, `"Deny"`, 1)))
	wantError(t, s, c.Principal, "GetRole", params("RoleName", role.RoleName), "AccessDenied")
	if err := s.CallerIdentity(context.Background(), c.Principal, func(string, string) bool { return true }); err != nil {
		t.Fatal("identity denied by policy")
	}
	wantError(t, s, c.Principal, "GetUser", nil, "ValidationError")
	wantError(t, s, c.Principal, "CreateAccessKey", nil, "ValidationError")
	wantError(t, s, c.Principal, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "chain"), "AccessDenied")
	for _, duration := range []string{"899", "3601", "43201"} {
		wantError(t, s, admin, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "duration", "DurationSeconds", duration), "ValidationError")
	}
	min := run(t, s, admin, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "duration", "DurationSeconds", "900")).Session
	if min.Credentials.Expiration.Sub(now) != 15*time.Minute {
		t.Fatal("minimum duration mismatch")
	}
	run(t, s, admin, "UpdateAccessKey", params("AccessKeyId", bootstrapKey, "Status", "Inactive"))
	if err := s.CallerIdentity(context.Background(), c.Principal, func(string, string) bool { return true }); err != nil {
		t.Fatal("source key disable revoked session")
	}
	// Re-enable through fixture state only to complete deterministic component teardown.
	s.keys[bootstrapKey].Status = "Active"
	now = first.Credentials.Expiration
	wantError(t, s, c.Principal, "GetRole", params("RoleName", role.RoleName), "UnrecognizedClientException")
	run(t, s, admin, "DeleteRolePolicy", params("RoleName", role.RoleName, "PolicyName", "read"))
	run(t, s, admin, "DeleteRole", params("RoleName", role.RoleName))
	if _, ok := s.Lookup(context.Background(), second.Credentials.AccessKeyID); ok {
		t.Fatal("deleted role session survived")
	}
	recreated := createRole(t, s, admin, "Reader", admin.ARN)
	if recreated.RoleID == role.RoleID {
		t.Fatal("role ID reused")
	}
	wantError(t, s, c.Principal, "GetRole", params("RoleName", role.RoleName), "UnrecognizedClientException")
}

func TestRoleSessionBoundsAndAtomicFailures(t *testing.T) {
	s, admin := setup(t)
	role := createRole(t, s, admin, "Reader", admin.ARN)
	invalid := []url.Values{
		params("RoleName", "bad name", "AssumeRolePolicyDocument", trust(admin.ARN)),
		params("RoleName", "Bad", "AssumeRolePolicyDocument", trust(admin.ARN), "MaxSessionDuration", "3599"),
		params("RoleName", "Bad", "AssumeRolePolicyDocument", trust(admin.ARN), "Description", strings.Repeat("a", 1001)),
		params("RoleName", "Bad", "AssumeRolePolicyDocument", trust(admin.ARN), "Description", "☃"),
	}
	for _, v := range invalid {
		wantError(t, s, admin, "CreateRole", v, "ValidationError")
	}
	for _, v := range []url.Values{params("RoleArn", role.ARN, "RoleSessionName", "a"), params("RoleArn", role.ARN, "RoleSessionName", "valid", "ExternalId", "a"), params("RoleArn", "arn:aws:iam::000000000002:role/Reader", "RoleSessionName", "valid")} {
		wantError(t, s, admin, "AssumeRole", v, "ValidationError")
	}
	bigTrust := strings.Replace(trust(admin.ARN), `"Statement":`, `"Id":"`+strings.Repeat("a", 2048)+`","Statement":`, 1)
	wantError(t, s, admin, "UpdateAssumeRolePolicy", params("RoleName", "Reader", "PolicyDocument", bigTrust), "LimitExceeded")
	for i := 0; i < 10; i++ {
		run(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", fmt.Sprintf("p%d", i), "PolicyDocument", allow("iam:GetRole", role.ARN)))
	}
	wantError(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", "extra", "PolicyDocument", allow("iam:GetRole", role.ARN)), "LimitExceeded")
	huge := strings.Replace(allow("iam:GetRole", role.ARN), `"Statement":`, `"Id":"`+strings.Repeat("a", 10240)+`","Statement":`, 1)
	wantError(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", "p0", "PolicyDocument", huge), "LimitExceeded")
	for _, action := range []string{"CreateRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "DeleteRolePolicy", "DeleteRole", "AssumeRole"} {
		t.Run(action, func(t *testing.T) {
			for _, phase := range []string{"attempt", "result"} {
				state, p := setup(t)
				r := createRole(t, state, p, "Reader", p.ARN)
				v := params("RoleName", "Reader")
				switch action {
				case "CreateRole":
					v = params("RoleName", "New", "AssumeRolePolicyDocument", trust(p.ARN))
				case "UpdateAssumeRolePolicy":
					v.Set("PolicyDocument", strings.Replace(trust(p.ARN), `"Allow"`, `"Deny"`, 1))
				case "PutRolePolicy":
					v.Set("PolicyName", "read")
					v.Set("PolicyDocument", allow("iam:GetRole", r.ARN))
				case "DeleteRolePolicy":
					run(t, state, p, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", "read", "PolicyDocument", allow("iam:GetRole", r.ARN)))
					v.Set("PolicyName", "read")
				case "DeleteRole":
					assumeRole(t, state, p, r, "existing")
				case "AssumeRole":
					v = params("RoleArn", r.ARN, "RoleSessionName", "new-session")
				}
				originalTrust := state.roles["reader"].AssumeRolePolicyDocument
				originalPolicies := len(state.roles["reader"].policies)
				originalSessions := len(state.sessions)
				_, e := state.Execute(context.Background(), p, action, v, func(stage, resource string) bool {
					if resource == "" {
						t.Fatal("audit missing role ID")
					}
					return stage != phase
				})
				if e == nil || e.Code != "InternalFailure" || len(state.roles) != 1 || state.roles["reader"].AssumeRolePolicyDocument != originalTrust || len(state.roles["reader"].policies) != originalPolicies || len(state.sessions) != originalSessions {
					t.Fatal("audit failure partially mutated state")
				}
			}
		})
	}
}
func TestSessionQuotasExpiryAndConcurrency(t *testing.T) {
	s, admin := setup(t)
	now := s.config.Clock()
	s.config.Clock = func() time.Time { return now }
	role := createRole(t, s, admin, "Reader", admin.ARN)
	for i := 0; i < 990; i++ {
		run(t, s, admin, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "quota", "DurationSeconds", "900"))
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := s.Execute(context.Background(), admin, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "quota", "DurationSeconds", "900"), func(string, string) bool { return true })
			if e == nil {
				mu.Lock()
				success++
				mu.Unlock()
			} else if e.Code != "LimitExceeded" {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if success != 10 || len(s.sessions) != MaxSessions {
		t.Fatal("concurrent quota over-allocation")
	}
	full := Counts{Users: 1, Roles: 1, AccessKeys: 1, LiveSessions: MaxSessions, RetainedSessions: MaxSessions}
	requireRejectedSessionCounts(t, s, context.Background(), admin, params("RoleArn", role.ARN, "RoleSessionName", "quota", "DurationSeconds", "900"), "LimitExceeded", 409, full, func(string, string) bool {
		t.Fatal("full session quota reached mutation admission")
		return false
	})
	now = now.Add(15 * time.Minute)
	if s.Counts() != (Counts{Users: 1, Roles: 1, AccessKeys: 1, RetainedSessions: MaxSessions}) {
		t.Fatal("diagnostics swept expired quota records")
	}
	run(t, s, admin, "AssumeRole", params("RoleArn", role.ARN, "RoleSessionName", "reclaimed"))
	if len(s.sessions) != 1 || s.Counts() != (Counts{Users: 1, Roles: 1, AccessKeys: 1, LiveSessions: 1, RetainedSessions: 1}) {
		t.Fatal("expired sessions not reclaimed")
	}
	for i := 1; i < MaxRoles; i++ {
		createRole(t, s, admin, fmt.Sprintf("Role%d", i), admin.ARN)
	}
	wantError(t, s, admin, "CreateRole", params("RoleName", "Extra", "AssumeRolePolicyDocument", trust(admin.ARN)), "LimitExceeded")
}
func TestStableIDsNeverReuseAfterAbortedOrDeletedAllocations(t *testing.T) {
	s, admin := setup(t)
	s.config.Random = zeroReader{}
	first := run(t, s, admin, "CreateUser", params("UserName", "Alice")).User
	run(t, s, admin, "DeleteUser", params("UserName", "Alice"))
	second := run(t, s, admin, "CreateUser", params("UserName", "Alice")).User
	if first.UserID == second.UserID {
		t.Fatal("reused user ID under repeated random bytes")
	}
	role := createRole(t, s, admin, "Reader", admin.ARN)
	run(t, s, admin, "DeleteRole", params("RoleName", "Reader"))
	if createRole(t, s, admin, "Reader", admin.ARN).RoleID == role.RoleID {
		t.Fatal("reused role ID under repeated random bytes")
	}
	s.config.Random = rand.Reader
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// IAM-ATOMIC-001: cancellation, RNG failure and panicking audit admit no session.
func TestRoleSessionFailureBoundaries(t *testing.T) {
	for _, action := range []string{"CreateRole", "AssumeRole"} {
		t.Run(action, func(t *testing.T) {
			for _, failure := range []string{"random", "canceled", "cancel-attempt", "panic-attempt", "panic-result"} {
				t.Run(failure, func(t *testing.T) {
					s, admin := setup(t)
					role := createRole(t, s, admin, "Reader", admin.ARN)
					v := params("RoleName", "New", "AssumeRolePolicyDocument", trust(admin.ARN))
					if action == "AssumeRole" {
						v = params("RoleArn", role.ARN, "RoleSessionName", "new-session")
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if failure == "random" {
						s.config.Random = failedRandom{}
					}
					if failure == "canceled" {
						cancel()
					}
					_, err := s.Execute(ctx, admin, action, v, func(stage, _ string) bool {
						if failure == "cancel-attempt" && stage == "attempt" {
							cancel()
						}
						if failure == "panic-"+stage {
							panic("synthetic-secret-canary")
						}
						return true
					})
					if err == nil || len(s.roles) != 1 || len(s.sessions) != 0 {
						t.Fatal("failed request partially allocated state")
					}
				})
			}
		})
	}
}
func TestRoleDescriptionCopiesAndBounds(t *testing.T) {
	s, admin := setup(t)
	role := run(t, s, admin, "CreateRole", params("RoleName", "Empty", "Description", "", "AssumeRolePolicyDocument", trust(admin.ARN))).Role
	if role.Description == nil || *role.Description != "" {
		t.Fatal("explicit empty description lost")
	}
	*role.Description = "modified outside lock"
	got := run(t, s, admin, "GetRole", params("RoleName", "Empty")).Role
	if got.Description == nil || *got.Description != "" {
		t.Fatal("description copy aliases state")
	}
	*got.Description = "mutated copy"
	listed := run(t, s, admin, "ListRoles", nil).Roles
	if len(listed) != 1 || listed[0].Description == nil || *listed[0].Description != "" {
		t.Fatal("read/list copy aliases state")
	}
	*listed[0].Description = "modified list"
	if *run(t, s, admin, "GetRole", params("RoleName", "Empty")).Role.Description != "" {
		t.Fatal("list changed state")
	}
	maximum := run(t, s, admin, "CreateRole", params("RoleName", "Maximum", "Description", strings.Repeat("é", 1000), "MaxSessionDuration", "43200", "AssumeRolePolicyDocument", trust(admin.ARN))).Role
	if maximum.Description == nil || len([]rune(*maximum.Description)) != 1000 || maximum.MaxSessionDuration != 43200 {
		t.Fatal("model bounds rejected")
	}
	output := run(t, s, admin, "AssumeRole", params("RoleArn", maximum.ARN, "RoleSessionName", "maximum", "DurationSeconds", "43200")).Session
	if output.Credentials.Expiration.Sub(s.config.Clock()) != 12*time.Hour {
		t.Fatal("maximum duration mismatch")
	}
}

func TestRoleAggregatePolicyQuotaPreservesOldDocument(t *testing.T) {
	s, admin := setup(t)
	role := createRole(t, s, admin, "Reader", admin.ARN)
	text := strings.Replace(allow("iam:GetRole", role.ARN), `"Statement":`, `"Id":"`+strings.Repeat("a", 3400)+`","Statement":`, 1)
	for _, n := range []string{"one", "two"} {
		run(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", n, "PolicyDocument", text))
	}
	original := allow("iam:GetRole", role.ARN)
	run(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", "three", "PolicyDocument", original))
	wantError(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", "three", "PolicyDocument", text), "LimitExceeded")
	if run(t, s, admin, "GetRolePolicy", params("RoleName", "Reader", "PolicyName", "three")).PolicyDocument != encoded(original) {
		t.Fatal("aggregate failure replaced policy")
	}
}

func TestSessionExpiryAtMutationAdmission(t *testing.T) {
	for _, action := range []string{"CreateUser", "CreateRole"} {
		t.Run(action, func(t *testing.T) {
			s, admin := setup(t)
			now := s.config.Clock()
			s.config.Clock = func() time.Time { return now }
			role := createRole(t, s, admin, "Reader", admin.ARN)
			run(t, s, admin, "PutRolePolicy", params("RoleName", "Reader", "PolicyName", "create", "PolicyDocument", allow("iam:*", "*")))
			session := assumeRole(t, s, admin, role, "expires")
			principal := credential(t, s, session.Credentials.AccessKeyID).Principal
			v := params("UserName", "New")
			if action == "CreateRole" {
				v = params("RoleName", "New", "AssumeRolePolicyDocument", trust(admin.ARN))
			}
			_, err := s.Execute(context.Background(), principal, action, v, func(stage, _ string) bool {
				if stage == "attempt" {
					now = session.Credentials.Expiration
				}
				return true
			})
			if err == nil || len(s.roles) != 1 || len(s.users) != 1 {
				t.Fatal("expired credential committed mutation")
			}
		})
	}
}
