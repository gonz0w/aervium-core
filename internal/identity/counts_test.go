// SPDX-License-Identifier: BSD-3-Clause
package identity

import (
	"context"
	"testing"
	"time"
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
