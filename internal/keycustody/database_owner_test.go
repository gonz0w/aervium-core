// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// In-memory original-resource seam. No child, socket, driver, filesystem or
// kernel identity operation is invoked by these selected lifetime tests.
type fixtureDatabase struct {
	checks, closes     atomic.Int32
	once               sync.Once
	checkErr, closeErr error
	controls           *fixtureControls
	storage            *fixtureStorage
}

func (*fixtureDatabase) open(context.Context, *durableconfig.Config, *localidentity.Plan, localidentity.Credentials) error {
	panic("no process admission in pure lifetime test")
}
func (f *fixtureDatabase) revalidate(context.Context) error { f.checks.Add(1); return f.checkErr }
func (f *fixtureDatabase) close() error {
	f.once.Do(func() {
		if f.controls != nil && f.controls.closes.Load() != 0 || f.storage != nil && f.storage.closes.Load() != 0 {
			panic("outer ownership released ahead of DB join")
		}
		f.closes.Add(1)
	})
	return f.closeErr
}

func TestDatabaseOwnerNoDeadlineAcquiresNothing(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	long, stop := context.WithTimeout(context.Background(), time.Hour)
	defer stop()
	for _, ctx := range []context.Context{nil, context.Background(), canceled, long} {
		if p, e := newWriterDatabasePrefix(ctx, "/no-lookup/config-v1.json"); p != nil || e != errIdentityOwner {
			t.Fatal("unbounded admission acquired resources")
		}
	}
	if (&databasePrefix{}).revalidate() != errIdentityOwner {
		t.Fatal("missing prefix admitted")
	}
}

func TestDatabaseMetadataInheritedEnvironmentRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, env := range [][]string{nil, {"PATH=/synthetic", "pgHost=ignored"}} {
		if databaseAdmission(ctx, env) != nil {
			t.Fatal("ordinary parent metadata refused")
		}
	}
	for _, name := range []string{"PG", "PGHOST", "PGPASSWORD", "PGSERVICEFILE", "PGUNKNOWN"} {
		for _, suffix := range []string{"", "=", "=/synthetic"} {
			if databaseAdmission(ctx, []string{"PATH=/synthetic", name + suffix}) != errIdentityOwner {
				t.Fatal("parent inherited PG configuration admitted")
			}
		}
	}
}
func TestDatabaseOwnerConfirmedJoinPrecedesOuterRelease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	controls := &fixtureControls{}
	storage := &fixtureStorage{controls: controls}
	db := &fixtureDatabase{controls: controls, storage: storage}
	s := &identityOwnerState{controls: controls, storage: storage, database: db, databaseRequested: true, databaseReady: true}
	s.lifetime = fixtureLifetime(t, ctx, s.releaseCustody)
	beginLifetime(t, s.lifetime)
	if s.lifetime.finish(nil) != nil {
		t.Fatal("setup")
	}
	p := &databasePrefix{owner: &identityOwner{state: s}}
	copy := *p
	if p.close() != nil || db.closes.Load() != 1 || controls.closes.Load() != 1 || storage.closes.Load() != 1 || s.database != nil || s.storage != nil {
		t.Fatal("joined release ordering")
	}
	if copy.close() != nil || db.closes.Load() != 1 || copy.revalidate() != errIdentityOwner {
		t.Fatal("copy revived/retried original worker")
	}
	requireLifetimeTerminal(t, s.lifetime, identityClosed)
}
func TestDatabaseOwnerUncertainJoinRetainsAllOuterOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	controls := &fixtureControls{}
	storage := &fixtureStorage{controls: controls}
	db := &fixtureDatabase{controls: controls, storage: storage, closeErr: errors.New("unknown child or server release")}
	s := &identityOwnerState{controls: controls, storage: storage, database: db, databaseRequested: true, databaseReady: true}
	s.lifetime = fixtureLifetime(t, ctx, s.releaseCustody)
	beginLifetime(t, s.lifetime)
	if s.lifetime.finish(nil) != nil {
		t.Fatal("setup")
	}
	p := &databasePrefix{owner: &identityOwner{state: s}}
	if p.close() != errIdentityLifetimeShutdown || db.closes.Load() != 1 || controls.closes.Load() != 0 || storage.closes.Load() != 0 || s.database != db || s.storage != storage {
		t.Fatal("uncertain join dropped outer resources")
	}
	db.closeErr = nil
	if p.close() != errIdentityLifetimeShutdown || db.closes.Load() != 1 {
		t.Fatal("late completion retried cleanup")
	}
	if next, e := newWriterDatabasePrefix(ctx, "/no-lookup/config-v1.json"); next != nil || e != errIdentityLifetimeShutdown {
		t.Fatal("shutdown debt admitted successor")
	}
	requireLifetimeTerminal(t, s.lifetime, identityShutdown)
}
func TestDatabaseOwnerGuardFaultRetainsLockOnCleanupUncertainty(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	controls := &fixtureControls{}
	storage := &fixtureStorage{controls: controls}
	db := &fixtureDatabase{controls: controls, storage: storage, checkErr: errors.New("lost original guard"), closeErr: errors.New("unknown cleanup")}
	s := &identityOwnerState{controls: controls, boundControl: true, storage: storage, storageReady: true, database: db, databaseReady: true, databaseRequested: true}
	s.lifetime = fixtureLifetime(t, ctx, s.releaseCustody)
	beginLifetime(t, s.lifetime)
	if s.lifetime.finish(nil) != nil {
		t.Fatal("setup")
	}
	p := &databasePrefix{owner: &identityOwner{state: s}}
	// Missing native identity sources deliberately prove the DB failure occurs
	// before a later credential/source access. No fake evidence admits a caller.
	if p.revalidate() != errIdentityLifetimeShutdown || db.checks.Load() != 1 || storage.closes.Load() != 0 || controls.closes.Load() != 0 {
		t.Fatal("guard failure lost original lock")
	}
	requireLifetimeTerminal(t, s.lifetime, identityShutdown)
}
func TestDatabaseMetadataWriterRequestUsesOriginalPlan(t *testing.T) {
	initial := localidentity.Credentials{RealUID: 101, EffectiveUID: 101, SavedUID: 101, RealGID: 201, EffectiveGID: 201, SavedGID: 201, Groups: []uint32{201, 301, 302}}
	packet, e := databaseworker.WriterRequest(helperConfig(t), fixturePlan(t), initial, time.Now().Add(30*time.Second))
	if e != nil || len(packet) < 5 || len(packet) > databaseworker.MaxRequestBytes+4 {
		t.Fatal("fixed writer request", e)
	}
	initial.RealUID = 0
	if _, e = databaseworker.WriterRequest(helperConfig(t), fixturePlan(t), initial, time.Now().Add(30*time.Second)); e != databaseworker.ErrAdmission {
		t.Fatal("writer packet admitted mixed root identity")
	}
}
func TestDatabasePipeEmptyLiteralSyscallResults(t *testing.T) {
	for _, n := range []int{-1, 0} {
		if !emptyDatabasePipe(n, syscall.EAGAIN) {
			t.Fatal("FreeBSD empty pipe misclassified")
		}
	}
	for _, tc := range []struct {
		n int
		e error
	}{{0, nil}, {1, syscall.EAGAIN}, {-2, syscall.EAGAIN}, {-1, syscall.EBADF}, {1, nil}} {
		if emptyDatabasePipe(tc.n, tc.e) {
			t.Fatal("data/EOF/error accepted as no-prefetch")
		}
	}
}

func TestDatabasePipeParentCheckBudget(t *testing.T) {
	count := 0
	for i := 0; i < databaseworker.MaxChecks; i++ {
		next, ok := reserveDatabaseCheck(count)
		if !ok || next != count+1 {
			t.Fatal("admitted check refused")
		}
		count = next
	}
	if next, ok := reserveDatabaseCheck(count); ok || next != databaseworker.MaxChecks {
		t.Fatal("extra check admitted")
	}
	if _, ok := reserveDatabaseCheck(-1); ok {
		t.Fatal("invalid counter admitted")
	}
}

func TestDatabasePipeLateReadyJoinCannotRenewAttempt(t *testing.T) {
	original, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	live, stop := context.WithTimeout(original, 5*time.Second)
	defer stop()
	if !databaseJoinLive(original, live) {
		t.Fatal("live join refused")
	}
	expired, finish := context.WithDeadline(original, time.Now().Add(-time.Nanosecond))
	defer finish()
	// Model ready Wait/EOF/hook results arriving after the attempt, while the
	// enclosing action is still live: final completion must reject regardless
	// of which select case was scheduled first. No native process is launched.
	if original.Err() != nil || databaseJoinLive(original, expired) {
		t.Fatal("late ready results renewed the dependency budget")
	}
	cancel()
	if databaseJoinLive(original, live) {
		t.Fatal("canceled original action admitted join")
	}
}

func TestDatabasePipePreflightCannotRenewAttempt(t *testing.T) {
	now := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), now.Add(30*time.Second))
	defer cancel()
	deadline, err := databaseAttemptDeadline(ctx, now)
	if err != nil || !deadline.Equal(now.Add(5*time.Second)) {
		t.Fatal("original dependency cap missing")
	}
	// A late source/Start/pipe callback cannot move the deadline or admit a ready
	// result while the enclosing action remains live. No sleep or native operation.
	if !databaseAttemptLive(ctx, deadline, now.Add(4*time.Second)) || databaseAttemptLive(ctx, deadline, now.Add(5*time.Second)) || databaseAttemptLive(ctx, deadline, now.Add(6*time.Second)) {
		t.Fatal("preflight work escaped original attempt")
	}
	short, stop := context.WithDeadline(context.Background(), now.Add(time.Second))
	defer stop()
	if d, e := databaseAttemptDeadline(short, now); e != nil || !d.Equal(now.Add(time.Second)) {
		t.Fatal("remaining original action budget renewed")
	}
}
