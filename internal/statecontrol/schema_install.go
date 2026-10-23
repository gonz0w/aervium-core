// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"context"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// SchemaInstaller owns only its original child-side schema transaction. It
// neither dials nor supplies native/lock/catalog authority. The fixed worker
// must perform its full installed catalog comparison on this SAME original
// connection after Prepare and before Commit, and retain every cleanup join.
// Copies share one terminal state; no callback, observed hash or supplied proof
// can authorize an installation through this component.
type SchemaInstaller struct{ state *schemaInstallState }
type schemaInstallState struct {
	mu       sync.Mutex
	c        *Control
	database string
	phase    uint8 // 0 unused, 1 entered, 2 prepared, 3 terminal
	outcome  Outcome
	err      error
}

func (SchemaInstaller) String() string     { return "[schema installation redacted]" }
func (v SchemaInstaller) GoString() string { return v.String() }

// NewSchemaInstaller is effect-free and accepts no SQL, role or deadline
// override. The database is copied metadata from the original admitted plan.
// The complete finite install/comparison/commit uses this ORIGINAL <=5s context.
func NewSchemaInstaller(ctx context.Context, conn *pgx.Conn, database string) *SchemaInstaller {
	return newSchemaInstaller(ctx, &pgxSession{conn: conn}, database)
}
func newSchemaInstaller(ctx context.Context, s session, database string) *SchemaInstaller {
	c := &Control{controlState: &controlState{ctx: ctx, session: s, installer: true}}
	if ctx != nil {
		c.deadline, _ = ctx.Deadline()
	}
	c.failed = s == nil || !live(ctx) || time.Until(c.deadline) > 5*time.Second || !schemaDatabaseName(database)
	return &SchemaInstaller{state: &schemaInstallState{c: c, database: database}}
}
func (s *schemaInstallState) usable() bool {
	return s.c != nil && !s.c.failed && live(s.c.ctx) && time.Now().Before(s.c.deadline)
}
func (s *schemaInstallState) failBeforeBegin(clean bool) (Outcome, error) {
	s.phase = 3
	s.c.failed = true
	s.err = ErrCleanup
	if clean && live(s.c.ctx) && !s.c.session.closed() && s.c.session.status() == 'I' {
		s.c.release()
		s.err = ErrRejected
	}
	return s.outcome, s.err
}
func (s *schemaInstallState) abort() (Outcome, error) {
	s.phase = 3
	s.outcome, s.err = s.c.abort(s.c.ctx)
	return s.outcome, s.err
}
func (s *schemaInstallState) step(sql, tag string) error {
	c := s.c
	if !s.usable() || c.session.closed() || c.session.status() != 'T' || c.refreshTimeouts(c.ctx) != nil {
		return ErrRejected
	}
	actual, e := c.exec(c.ctx, sql)
	if e != nil || actual != tag || !s.usable() || c.session.closed() || c.session.status() != 'T' {
		return ErrRejected
	}
	return nil
}

// Prepare creates exactly the admitted empty schema/grant/manifest state in a
// held transaction. Success is explicitly uncommitted. It does not create
// roles, a database, accounts, keys, credentials or application state.
func (x *SchemaInstaller) Prepare() (Outcome, error) {
	if x == nil || x.state == nil || !x.state.mu.TryLock() {
		return Outcome{}, ErrRejected
	}
	s := x.state
	defer s.mu.Unlock()
	if s.phase == 2 {
		return s.abort()
	}
	if s.phase != 0 || !s.usable() {
		s.c.failed = true
		s.phase = 3
		return Outcome{}, ErrRejected
	}
	s.phase = 1
	c := s.c
	c.retain() // Before the first possible original connection operation.
	if c.session.closed() || c.session.status() != 'I' {
		return s.failBeforeBegin(false)
	}
	rows, e := c.read(c.ctx, qSession, 'I')
	if e != nil {
		return s.failBeforeBegin(false)
	}
	if !schemaInstallSession(rows) {
		return s.failBeforeBegin(true)
	}
	tag, e := c.exec(c.ctx, schemaInstallBegin)
	if e != nil || tag != "BEGIN" || !s.usable() || c.session.closed() || c.session.status() != 'T' {
		return s.abort()
	}
	if schemaInstallPreflight(c, s.database) != nil {
		return s.abort()
	}
	steps, ok := schemaInstallPlan(s.database)
	if !ok {
		return s.abort()
	}
	for _, step := range steps {
		if s.step(step.sql, step.tag) != nil {
			return s.abort()
		}
	}
	// The final RESET ROLE is part of the compiled plan. Re-admit administrator
	// session metadata, exact manifest and all seventeen EMPTY relations before
	// handing the original T session to the fixed worker's full catalog reader.
	rows, e = c.read(c.ctx, qSchemaSession, 'T')
	if e != nil || !schemaInstallSession(rows) || schemaInstallFinal(c) != nil || !s.usable() {
		return s.abort()
	}
	s.phase = 2
	return Outcome{Commit: NoCommitAttempt}, nil
}

// Commit is only the fixed worker's final stage after its independent full
// same-transaction catalog comparison. It accepts no caller catalog boolean or
// callback. A positive COMMIT followed by expiry is committed-but-unusable;
// an unconfirmed sent COMMIT is never rolled back, reconciled or replayed.
func (x *SchemaInstaller) Commit() (Outcome, error) {
	if x == nil || x.state == nil || !x.state.mu.TryLock() {
		return Outcome{}, ErrRejected
	}
	s := x.state
	defer s.mu.Unlock()
	if s.phase != 2 {
		s.c.failed = true
		s.phase = 3
		return Outcome{}, ErrRejected
	}
	if !s.usable() || s.c.session.closed() || s.c.session.status() != 'T' {
		return s.abort()
	}
	if schemaInstallFinal(s.c) != nil || s.c.refreshTimeouts(s.c.ctx) != nil {
		return s.abort()
	}
	s.phase = 3
	tag, e := s.c.exec(s.c.ctx, "COMMIT")
	if !s.c.commitEntered {
		return s.abort()
	}
	if e == nil && tag == "COMMIT" && !s.c.session.closed() && s.c.session.status() == 'I' {
		s.outcome.Commit = Committed
		if !s.usable() {
			s.c.failed = true
			s.err = ErrUnusable
			return s.outcome, s.err
		}
		s.c.release()
		return s.outcome, nil
	}
	s.c.failed = true
	if e == nil && tag == "ROLLBACK" && !s.c.session.closed() && s.c.session.status() == 'I' && live(s.c.ctx) {
		s.outcome.Commit, s.err = RolledBack, ErrRejected
		s.c.release()
		return s.outcome, s.err
	}
	s.outcome.Commit, s.err = CommitUnknown, ErrCommitUnknown
	return s.outcome, s.err
}

// Abort joins one original ROLLBACK under the remaining ORIGINAL context. It
// never creates a cleanup deadline or queries an uncertain commit. Repeated
// abort after confirmed rollback is a detached result, not another SQL attempt.
func (x *SchemaInstaller) Abort() (Outcome, error) {
	if x == nil || x.state == nil || !x.state.mu.TryLock() {
		return Outcome{}, ErrRejected
	}
	s := x.state
	defer s.mu.Unlock()
	if s.phase == 3 {
		if s.outcome.Commit == RolledBack {
			return s.outcome, nil
		}
		if s.err != nil {
			return s.outcome, s.err
		}
		return s.outcome, ErrRejected
	}
	if s.phase != 2 {
		s.c.failed = true
		s.phase = 3
		return Outcome{}, ErrRejected
	}
	out, e := s.abort()
	if out.Commit == RolledBack && e == ErrRejected {
		return out, nil
	}
	return out, e
}

func schemaInstallSession(rows [][][]byte) bool {
	if len(rows) != 1 || len(rows[0]) != 7 {
		return false
	}
	want := []string{"postgres", "postgres", "on", "on", "on", "t", "hex"}
	for i, v := range want {
		if string(rows[0][i]) != v {
			return false
		}
	}
	return true
}
func schemaInstallFinal(c *Control) error {
	if c.refreshTimeouts(c.ctx) != nil || c.manifest(c.ctx) != nil {
		return ErrRejected
	}
	rows, e := c.read(c.ctx, qEmpty, 'T')
	if e != nil || len(rows) != 1 || len(rows[0]) != 17 {
		return ErrRejected
	}
	for _, v := range rows[0] {
		if string(v) != "f" {
			return ErrRejected
		}
	}
	return nil
}
