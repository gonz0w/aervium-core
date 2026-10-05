// SPDX-License-Identifier: BSD-3-Clause
package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type userNameCountingRandom struct {
	reader io.Reader
	reads  int
}

func (r *userNameCountingRandom) Read(p []byte) (int, error) {
	r.reads++
	return r.reader.Read(p)
}

// IAM-USER-001, IAM-KEY-001, IAM-POLICY-002, IAM-ID-001: the pinned
// existingUserNameType admits 1..128 ASCII name characters on these ten inputs.
// Authorization still precedes absence, and rejected calls cannot allocate,
// invoke mutation admission, or change complete known public identity state.
func TestExistingUserNameModelBounds(t *testing.T) {
	s, admin := setup(t)
	u := run(t, s, admin, "CreateUser", params("UserName", "Alice")).User
	k := run(t, s, admin, "CreateAccessKey", params("UserName", "Alice")).Key
	text := allow("iam:*", u.ARN)
	run(t, s, admin, "PutUserPolicy", params("UserName", "Alice", "PolicyName", "self", "PolicyDocument", text))
	caller, ok := s.Lookup(context.Background(), k.AccessKeyID)
	if !ok {
		t.Fatal("missing known caller")
	}
	root, ok := s.Lookup(context.Background(), bootstrapKey)
	if !ok {
		t.Fatal("missing known administrator")
	}
	random := &userNameCountingRandom{reader: rand.Reader}
	s.config.Random = random
	snapshot := func() string {
		t.Helper()
		results := []Result{run(t, s, admin, "ListUsers", nil)}
		for _, target := range []struct{ name, policy string }{{"bootstrap", "bootstrap-admin"}, {"Alice", "self"}} {
			results = append(results,
				run(t, s, admin, "GetUser", params("UserName", target.name)),
				run(t, s, admin, "ListAccessKeys", params("UserName", target.name)),
				run(t, s, admin, "ListUserPolicies", params("UserName", target.name)),
				run(t, s, admin, "GetUserPolicy", params("UserName", target.name, "PolicyName", target.policy)))
		}
		encoded, err := json.Marshal(results)
		if err != nil {
			t.Fatal("cannot snapshot public state")
		}
		return string(encoded)
	}
	before, counts := snapshot(), s.Counts()
	actions := []string{"GetUser", "DeleteUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "GetUserPolicy", "ListUserPolicies", "DeleteUserPolicy"}
	for _, action := range actions {
		for _, boundary := range []struct {
			name  string
			valid bool
		}{
			{"z", true},
			{strings.Repeat("z", 64), true},
			{strings.Repeat("z", 65), true},
			{strings.Repeat("z", 118) + "_+=,.@-A09", true},
			{strings.Repeat("z", 129), false},
			{"", false},
			{"bad name", false},
			{"é", false},
		} {
			for _, ordinary := range []bool{false, true} {
				t.Run(action+"/"+strconv.Itoa(len(boundary.name))+"/"+strconv.FormatBool(ordinary), func(t *testing.T) {
					p := url.Values{"UserName": {boundary.name}}
					if action == "UpdateAccessKey" || action == "DeleteAccessKey" {
						p.Set("AccessKeyId", k.AccessKeyID)
					}
					if action == "UpdateAccessKey" {
						p.Set("Status", "Inactive")
					}
					if action == "PutUserPolicy" || action == "GetUserPolicy" || action == "DeleteUserPolicy" {
						p.Set("PolicyName", "self")
					}
					if action == "PutUserPolicy" {
						p.Set("PolicyDocument", text)
					}
					principal, code, status := admin, "ValidationError", 400
					if ordinary {
						principal = caller.Principal
					}
					if boundary.valid {
						code, status = "NoSuchEntity", 404
						if ordinary {
							code, status = "AccessDenied", 403
						}
					}
					_, e := s.Execute(context.Background(), principal, action, p, func(string, string) bool {
						t.Fatal("rejected target invoked admission")
						return false
					})
					if e == nil || e.Code != code || e.Status != status {
						t.Fatalf("expected %s/%d, got %v", code, status, e)
					}
					current, currentOK := s.Lookup(context.Background(), k.AccessKeyID)
					currentRoot, rootOK := s.Lookup(context.Background(), bootstrapKey)
					if snapshot() != before || s.Counts() != counts || random.reads != 0 || !currentOK || !rootOK || !reflect.DeepEqual(current, caller) || !reflect.DeepEqual(currentRoot, root) {
						t.Fatal("rejected target changed public state, credentials, counts or randomness")
					}
				})
			}
		}
	}
	for _, size := range []int{65, 128, 129} {
		wantError(t, s, admin, "CreateUser", params("UserName", strings.Repeat("z", size)), "ValidationError")
	}
	if snapshot() != before || s.Counts() != counts || random.reads != 0 {
		t.Fatal("invalid creation changed state or allocated")
	}
}

// IAM-USER-001, IAM-ID-001: creation retains userNameType's 64-character
// maximum; every supported punctuation character survives creation/read.
func TestCreateUserValidNameBounds(t *testing.T) {
	for _, name := range []string{"a", strings.Repeat("A", 62) + "+=", "Aa09_+=,.@-"} {
		t.Run(strconv.Itoa(len(name)), func(t *testing.T) {
			s, admin := setup(t)
			u := run(t, s, admin, "CreateUser", params("UserName", name)).User
			if u.UserName != name || u.Path != "/" || u.ARN != s.userARN("/", name) || u.UserID == "" || u.CreateDate.IsZero() {
				t.Fatal("invalid created fields")
			}
			if got := run(t, s, admin, "GetUser", params("UserName", strings.ToLower(name))).User; !reflect.DeepEqual(got, u) {
				t.Fatal("read changed created fields")
			}
			wantError(t, s, admin, "CreateUser", params("UserName", strings.ToUpper(name)), "EntityAlreadyExists")
			run(t, s, admin, "DeleteUser", params("UserName", name))
			wantError(t, s, admin, "GetUser", params("UserName", name), "NoSuchEntity")
		})
	}
}
