// SPDX-License-Identifier: BSD-3-Clause
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

const bootstrapKey = "TESTKEY00000000000001"

func setup(t testing.TB) (*Store, sigv4.Principal) {
	t.Helper()
	s, err := New(Config{Account: "000000000001", Clock: func() time.Time { return time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC) }, Random: rand.Reader, BootstrapUserID: "synthetic-bootstrap-id", BootstrapKeyID: bootstrapKey, BootstrapSecret: "synthetic-only-secret"})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := s.Lookup(context.Background(), bootstrapKey)
	return s, c.Principal
}
func params(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}
func run(t testing.TB, s *Store, p sigv4.Principal, action string, v url.Values) Result {
	t.Helper()
	r, e := s.Execute(context.Background(), p, action, v, func(string, string) bool { return true })
	if e != nil {
		t.Fatalf("%s failed: %s", action, e.Code)
	}
	return r
}
func wantError(t testing.TB, s *Store, p sigv4.Principal, action string, v url.Values, code string) {
	t.Helper()
	_, e := s.Execute(context.Background(), p, action, v, func(string, string) bool { return true })
	if e == nil || e.Code != code {
		t.Fatalf("%s expected %s got %v", action, code, e)
	}
}
func allow(action, arn string) string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"` + action + `","Resource":"` + arn + `"}}`
}

// IAM-USER-001, IAM-KEY-001, IAM-ID-001: lifecycle, defaults, conflicts, secret-once.
func TestUserKeyPolicyLifecycle(t *testing.T) {
	s, admin := setup(t)
	first := run(t, s, admin, "CreateUser", params("UserName", "Alice", "Path", "/team/")).User
	if first.ARN != "arn:aws:iam::000000000001:user/team/Alice" || first.UserName != "Alice" || first.UserID == "" || first.CreateDate.IsZero() {
		t.Fatal("invalid modeled user")
	}
	got := run(t, s, admin, "GetUser", params("UserName", "aLiCe")).User
	if *got != *first {
		t.Fatal("identity changed")
	}
	wantError(t, s, admin, "CreateUser", params("UserName", "ALICE"), "EntityAlreadyExists")
	wantError(t, s, admin, "GetUser", params("UserName", "missing"), "NoSuchEntity")
	if run(t, s, admin, "GetUser", nil).User.UserName != "bootstrap" {
		t.Fatal("omission did not resolve caller")
	}
	key := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	if len(key.Secret) != 40 || len(key.AccessKeyID) != 20 || key.Status != "Active" {
		t.Fatal("invalid generated key")
	}
	c, exists := s.Lookup(context.Background(), key.AccessKeyID)
	if !exists || c.Principal.UserID != first.UserID {
		t.Fatal("key bound to wrong principal")
	}
	wantError(t, s, c.Principal, "GetUser", nil, "AccessDenied")
	text := allow("iam:GetUser", first.ARN)
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "read", "PolicyDocument", text))
	if run(t, s, c.Principal, "GetUser", nil).User.UserID != first.UserID {
		t.Fatal("self identity mismatch")
	}
	names := run(t, s, admin, "ListUserPolicies", params("UserName", "Alice")).PolicyNames
	if len(names) != 1 || names[0] != "read" {
		t.Fatal("policy list mismatch")
	}
	encoded := run(t, s, admin, "GetUserPolicy", params("UserName", "Alice", "PolicyName", "read")).PolicyDocument
	decoded, err := url.QueryUnescape(encoded)
	if err != nil || decoded != text || strings.Contains(encoded, "+") {
		t.Fatal("policy encoding mismatch")
	}
	run(t, s, admin, "CreateAccessKey", params("UserName", "Alice"))
	wantError(t, s, admin, "CreateAccessKey", params("UserName", "Alice"), "LimitExceeded")
	keys := run(t, s, admin, "ListAccessKeys", params("UserName", "Alice")).Keys
	if len(keys) != 2 {
		t.Fatal("key quota mismatch")
	}
	wantError(t, s, admin, "DeleteUser", params("UserName", "Alice"), "DeleteConflict")
	run(t, s, admin, "UpdateAccessKey", params("UserName", "Alice", "AccessKeyId", key.AccessKeyID, "Status", "Inactive"))
	cc, _ := s.Lookup(context.Background(), key.AccessKeyID)
	if cc.Active {
		t.Fatal("inactive key accepted")
	}
	wantError(t, s, c.Principal, "GetUser", nil, "UnrecognizedClientException")
	if e := s.CallerIdentity(context.Background(), c.Principal, func(string, string) bool { return true }); e == nil {
		t.Fatal("stale STS credential accepted")
	}
	run(t, s, admin, "UpdateAccessKey", params("UserName", "Alice", "AccessKeyId", key.AccessKeyID, "Status", "Active"))
	for _, k := range keys {
		run(t, s, admin, "DeleteAccessKey", params("UserName", "Alice", "AccessKeyId", k.AccessKeyID))
	}
	wantError(t, s, admin, "DeleteAccessKey", params("UserName", "Alice", "AccessKeyId", key.AccessKeyID), "NoSuchEntity")
	if _, ok := s.Lookup(context.Background(), key.AccessKeyID); ok {
		t.Fatal("deleted key retained")
	}
	wantError(t, s, admin, "DeleteUser", params("UserName", "Alice"), "DeleteConflict")
	run(t, s, admin, "DeleteUserPolicy", params("UserName", "Alice", "PolicyName", "read"))
	run(t, s, admin, "DeleteUser", params("UserName", "Alice"))
	next := run(t, s, admin, "CreateUser", params("UserName", "Alice", "Path", "/team/")).User
	if next.UserID == first.UserID {
		t.Fatal("recreated ID reused")
	}
	wantError(t, s, c.Principal, "GetUser", nil, "UnrecognizedClientException")
}

// IAM-POLICY-002: malformed replacement and quota errors preserve previous state.
func TestPoliciesAreAtomic(t *testing.T) {
	s, admin := setup(t)
	u := run(t, s, admin, "CreateUser", params("UserName", "Alice")).User
	k := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	c, _ := s.Lookup(context.Background(), k.AccessKeyID)
	original := allow("iam:GetUser", u.ARN)
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "read", "PolicyDocument", original))
	malformed := strings.Replace(original, `"Statement":{`, `"Statement":{"Condition":{},`, 1)
	wantError(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "read", "PolicyDocument", malformed), "MalformedPolicyDocument")
	got := run(t, s, admin, "GetUserPolicy", params("UserName", "Alice", "PolicyName", "read")).PolicyDocument
	decoded, _ := url.QueryUnescape(got)
	if decoded != original {
		t.Fatal("malformed replacement mutated state")
	}
	denied := strings.Replace(original, "Allow", "Deny", 1)
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "deny", "PolicyDocument", denied))
	wantError(t, s, c.Principal, "GetUser", nil, "AccessDenied")
	if e := s.CallerIdentity(context.Background(), c.Principal, func(string, string) bool { return true }); e != nil {
		t.Fatal("identity denied by policy")
	}
	run(t, s, admin, "DeleteUserPolicy", params("UserName", "Alice", "PolicyName", "deny"))
	for i := 1; i < MaxPolicies; i++ {
		run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", fmt.Sprint(i), "PolicyDocument", allow("iam:GetUser", "*")))
	}
	wantError(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "extra", "PolicyDocument", allow("iam:GetUser", "*")), "LimitExceeded")
	huge := strings.Replace(original, `"Statement":`, `"Id":"`+strings.Repeat("x", 2048)+`","Statement":`, 1)
	wantError(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "read", "PolicyDocument", huge), "LimitExceeded")
	got = run(t, s, admin, "GetUserPolicy", params("UserName", "Alice", "PolicyName", "read")).PolicyDocument
	decoded, _ = url.QueryUnescape(got)
	if decoded != original {
		t.Fatal("quota replacement mutated state")
	}
}

// IAM-PAGE-001: signed cursors cannot be moved across account/store/action/filter/user.
func TestPaginationIsolation(t *testing.T) {
	s, admin := setup(t)
	for _, name := range []string{"Zed", "Alice", "Bob"} {
		run(t, s, admin, "CreateUser", params("UserName", name, "Path", "/team/"))
	}
	first := run(t, s, admin, "ListUsers", params("PathPrefix", "/team/", "MaxItems", "1"))
	if len(first.Users) != 1 || first.Users[0].UserName != "Alice" || !first.IsTruncated || first.Marker == "" {
		t.Fatal("first page invalid")
	}
	second := run(t, s, admin, "ListUsers", params("PathPrefix", "/team/", "MaxItems", "1", "Marker", first.Marker))
	if second.Users[0].UserName != "Bob" {
		t.Fatal("wrong second page")
	}
	last := run(t, s, admin, "ListUsers", params("PathPrefix", "/team/", "MaxItems", "1", "Marker", second.Marker))
	if last.Users[0].UserName != "Zed" || last.IsTruncated || last.Marker != "" {
		t.Fatal("last page invalid")
	}
	for _, v := range []url.Values{params("PathPrefix", "/other/", "Marker", first.Marker), params("Marker", "corrupt"), params("Marker", first.Marker[:len(first.Marker)-1]+"!"), params("Marker", first.Marker, "MaxItems", "0")} {
		wantError(t, s, admin, "ListUsers", v, "ValidationError")
	}
	wantError(t, s, admin, "ListAccessKeys", params("Marker", first.Marker), "ValidationError")
	other, otherAdmin := setup(t)
	wantError(t, other, otherAdmin, "ListUsers", params("PathPrefix", "/team/", "Marker", first.Marker), "ValidationError")
	run(t, s, admin, "CreateAccessKey", nil)
	page := run(t, s, admin, "ListAccessKeys", params("MaxItems", "1"))
	if !page.IsTruncated {
		t.Fatal("key pagination missing")
	}
	wantError(t, s, admin, "ListAccessKeys", params("UserName", "Alice", "Marker", page.Marker), "ValidationError")
	for i := 0; i < 2; i++ {
		run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", fmt.Sprint(i), "PolicyDocument", allow("iam:GetUser", "*")))
	}
	pol := run(t, s, admin, "ListUserPolicies", params("UserName", "Alice", "MaxItems", "1"))
	if !pol.IsTruncated {
		t.Fatal("policy pagination missing")
	}
	final := run(t, s, admin, "ListUserPolicies", params("UserName", "Alice", "Marker", pol.Marker))
	if len(final.PolicyNames) != 1 || final.IsTruncated {
		t.Fatal("policy final page invalid")
	}
	run(t, s, admin, "DeleteUser", params("UserName", "Bob"))
	run(t, s, admin, "CreateUser", params("UserName", "Carol", "Path", "/team/"))
	changed := run(t, s, admin, "ListUsers", params("PathPrefix", "/team/", "Marker", first.Marker))
	if len(changed.Users) != 2 || changed.Users[0].UserName != "Carol" {
		t.Fatal("mutation pagination invalid")
	}
}

type failedRandom struct{}

func (failedRandom) Read([]byte) (int, error) { return 0, errors.New("synthetic-random-failure") }

// IAM-ATOMIC-001, M1-AUDIT-001: every admission/failure path preserves state.
func TestFailureBeforeAndAfterAuditAdmission(t *testing.T) {
	for _, kind := range []string{"attempt", "result", "panic", "cancel", "random"} {
		t.Run(kind, func(t *testing.T) {
			s, admin := setup(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "random" {
				s.config.Random = failedRandom{}
			}
			phases := []string{}
			_, err := s.Execute(ctx, admin, "CreateUser", params("UserName", "Alice"), func(phase, resourceID string) bool {
				phases = append(phases, phase)
				if kind == "panic" {
					panic("private audit canary")
				}
				if kind == "cancel" {
					cancel()
				}
				return phase != kind
			})
			if err == nil {
				t.Fatal("failure committed")
			}
			if _, ok := s.users["alice"]; ok {
				t.Fatal("partial user state survived")
			}
			if kind == "result" && (len(phases) != 2 || phases[0] != "attempt" || phases[1] != "result") {
				t.Fatal("audit phases missing")
			}
		})
	}
	// Result-stage audit failures roll back each mutation shape, including revocation.
	s, admin := setup(t)
	u := run(t, s, admin, "CreateUser", params("UserName", "Alice"))
	_ = u
	k := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	text := allow("iam:GetUser", "*")
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "read", "PolicyDocument", text))
	for _, tc := range []struct {
		action string
		v      url.Values
	}{{"CreateAccessKey", params("UserName", "Alice")}, {"UpdateAccessKey", params("UserName", "Alice", "AccessKeyId", k.AccessKeyID, "Status", "Inactive")}, {"DeleteAccessKey", params("UserName", "Alice", "AccessKeyId", k.AccessKeyID)}, {"PutUserPolicy", params("UserName", "Alice", "PolicyName", "read", "PolicyDocument", strings.Replace(text, "Allow", "Deny", 1))}, {"DeleteUserPolicy", params("UserName", "Alice", "PolicyName", "read")}} {
		_, e := s.Execute(context.Background(), admin, tc.action, tc.v, func(phase, resourceID string) bool { return phase == "attempt" })
		if e == nil {
			t.Fatal("audit failure succeeded")
		}
		credential, ok := s.Lookup(context.Background(), k.AccessKeyID)
		if !ok || !credential.Active || len(s.users["alice"].keys) != 1 || s.users["alice"].policies["read"].text != text {
			t.Fatal("mutation rollback failed")
		}
	}
	run(t, s, admin, "DeleteAccessKey", params("UserName", "Alice", "AccessKeyId", k.AccessKeyID))
	run(t, s, admin, "DeleteUserPolicy", params("UserName", "Alice", "PolicyName", "read"))
	_, e := s.Execute(context.Background(), admin, "DeleteUser", params("UserName", "Alice"), func(phase, resourceID string) bool { return phase == "attempt" })
	if e == nil || s.users["alice"] == nil {
		t.Fatal("delete rollback failed")
	}
}

// IAM-ATOMIC-001: shared quotas and current privileges are checked under the lock.
func TestConcurrentAllocationAndRevocation(t *testing.T) {
	s, admin := setup(t)
	run(t, s, admin, "CreateUser", params("UserName", "Alice"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Execute(context.Background(), admin, "CreateAccessKey", params("UserName", "Alice"), func(string, string) bool { return true })
			if err == nil {
				mu.Lock()
				success++
				mu.Unlock()
			} else if err.Code != "LimitExceeded" {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if success != 2 {
		t.Fatal("concurrent quota exceeded")
	}
	keys := run(t, s, admin, "ListAccessKeys", params("UserName", "Alice")).Keys
	c, _ := s.Lookup(context.Background(), keys[0].AccessKeyID)
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "create", "PolicyDocument", allow("iam:CreateUser", "*")))
	run(t, s, admin, "UpdateAccessKey", params("UserName", "Alice", "AccessKeyId", keys[0].AccessKeyID, "Status", "Inactive"))
	wantError(t, s, c.Principal, "CreateUser", params("UserName", "stale-key"), "UnrecognizedClientException")
	run(t, s, admin, "UpdateAccessKey", params("UserName", "Alice", "AccessKeyId", keys[0].AccessKeyID, "Status", "Active"))
	run(t, s, admin, "DeleteUserPolicy", params("UserName", "Alice", "PolicyName", "create"))
	wantError(t, s, c.Principal, "CreateUser", params("UserName", "stale-policy"), "AccessDenied")
}

func TestModelConstraints(t *testing.T) {
	s, admin := setup(t)
	for _, tc := range []struct {
		action string
		v      url.Values
	}{{"CreateUser", nil}, {"CreateUser", params("UserName", "bad name")}, {"CreateUser", params("UserName", strings.Repeat("x", 65))}, {"CreateUser", params("UserName", "ok", "Path", "/unterminated")}, {"CreateUser", params("UserName", "ok", "Path", "/é/")}, {"ListUsers", params("MaxItems", "1001")}, {"UpdateAccessKey", params("AccessKeyId", "short", "Status", "Active")}, {"UpdateAccessKey", params("AccessKeyId", bootstrapKey, "Status", "bad")}, {"GetUser", params("Tags.member.1.Key", "x")}} {
		wantError(t, s, admin, tc.action, tc.v, "ValidationError")
	}
	for len(s.users) < MaxUsers {
		run(t, s, admin, "CreateUser", params("UserName", fmt.Sprintf("u%03d", len(s.users))))
	}
	wantError(t, s, admin, "CreateUser", params("UserName", "overflow"), "LimitExceeded")
	s.config.Random = io.LimitReader(rand.Reader, 0)
	_, err := s.Execute(context.Background(), admin, "CreateAccessKey", nil, func(string, string) bool { return true })
	if err == nil || len(s.keys) != 1 {
		t.Fatal("random failure allocated key")
	}
}

// IAM-PAGE-001: arbitrary decoding plus valid cursor round trips, MAC tampering,
// operation/filter binding and independent-process key isolation.
func FuzzMarker(f *testing.F) {
	f.Add("corrupt")
	f.Add("")
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 320 {
			t.Skip()
		}
		s, _ := setup(t)
		_, _ = s.decodeMarker(value, [32]byte{})
		binding := sha256.Sum256([]byte(value))
		cursor := "c" + value[:min(len(value), 63)]
		marker := s.encodeMarker(cursor, binding)
		if got, ok := s.decodeMarker(marker, binding); !ok || got != cursor {
			t.Fatal("IAM-PAGE-001: cursor round trip failed")
		}
		foreign := binding
		foreign[0] ^= 1
		if _, ok := s.decodeMarker(marker, foreign); ok {
			t.Fatal("IAM-PAGE-001: foreign operation/filter binding accepted")
		}
		other := &Store{markerKey: s.markerKey}
		other.markerKey[0] ^= 1
		if _, ok := other.decodeMarker(marker, binding); ok {
			t.Fatal("IAM-PAGE-001: foreign process marker accepted")
		}
		data, err := base64.RawURLEncoding.DecodeString(marker)
		if err != nil {
			t.Fatal("synthetic marker encoding failed")
		}
		data[int(binding[0])%len(data)] ^= 1
		if _, ok := s.decodeMarker(base64.RawURLEncoding.EncodeToString(data), binding); ok {
			t.Fatal("IAM-PAGE-001: altered marker accepted")
		}
	})
}

// IAM-ATOMIC-001: a deleted key's verified context cannot authorize a reallocated
// identifier, even if a synthetic RNG recreates identical public key material.
func TestCredentialAllocationBinding(t *testing.T) {
	s, admin := setup(t)
	run(t, s, admin, "CreateUser", params("UserName", "Alice"))
	key := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	stale, _ := s.Lookup(context.Background(), key.AccessKeyID)
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "read", "PolicyDocument", allow("iam:GetUser", "*")))
	run(t, s, admin, "DeleteAccessKey", params("UserName", "Alice", "AccessKeyId", key.AccessKeyID))
	// Substitute the old public ID into a newly allocated record to model collision.
	fresh := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	s.mu.Lock()
	record := s.keys[fresh.AccessKeyID]
	delete(s.keys, fresh.AccessKeyID)
	delete(s.users["alice"].keys, fresh.AccessKeyID)
	record.AccessKeyID = key.AccessKeyID
	s.keys[key.AccessKeyID] = record
	s.users["alice"].keys[key.AccessKeyID] = record
	s.mu.Unlock()
	wantError(t, s, stale.Principal, "GetUser", nil, "UnrecognizedClientException")
	if e := s.CallerIdentity(context.Background(), stale.Principal, func(string, string) bool { return true }); e == nil {
		t.Fatal("reallocated STS context accepted")
	}
	current, _ := s.Lookup(context.Background(), key.AccessKeyID)
	run(t, s, current.Principal, "GetUser", nil)
}
