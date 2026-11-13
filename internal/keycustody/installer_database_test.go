// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/installerbinding"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// In-memory components exercise the REAL root composition/lifetime; no native
// capture/file/sysctl/lock, driver, database, child or credential is used.
type installerNativeFixture struct {
	f                           *installerFixture
	provenance                  installerbinding.Provenance
	openErr, checkErr, closeErr error
	onOpen                      func()
}

func (n *installerNativeFixture) Open(context.Context) error {
	n.f.event("native-open")
	if n.onOpen != nil {
		n.onOpen()
	}
	return n.openErr
}
func (n *installerNativeFixture) Check() error { n.f.event("native-check"); return n.checkErr }
func (n *installerNativeFixture) Snapshot() (installerbinding.Provenance, error) {
	n.f.event("native-snapshot")
	return n.provenance, n.checkErr
}
func (n *installerNativeFixture) Close() error { n.f.event("native-close"); return n.closeErr }

type installerWorkerFixture struct {
	f                           *installerFixture
	ctx                         context.Context
	binding                     databaseworker.InstallerBinding
	credentials                 localidentity.Credentials
	values                      durableconfig.Values
	openErr, checkErr, closeErr error
	onOpen                      func()
	closed                      bool
}

func (w *installerWorkerFixture) openInstaller(ctx context.Context, c *durableconfig.Config, initial localidentity.Credentials, binding databaseworker.InstallerBinding) error {
	w.f.event("database-open")
	w.ctx = ctx
	w.binding = binding
	w.credentials = initial
	w.values, _ = c.Values()
	if w.onOpen != nil {
		w.onOpen()
	}
	return w.openErr
}
func (w *installerWorkerFixture) revalidate(ctx context.Context) error {
	w.f.event("database-check")
	if ctx != w.ctx || w.closed {
		return errIdentityOwner
	}
	return w.checkErr
}
func (w *installerWorkerFixture) close() error {
	if !w.closed {
		w.f.event("database-close")
		w.closed = true
	}
	return w.closeErr
}
func installerDatabaseFixture(t *testing.T) (*installerFixture, *installerNativeFixture, *installerWorkerFixture, installerStorageOps) {
	t.Helper()
	f := rootFixture(t)
	n := &installerNativeFixture{f: f, provenance: installerbinding.Provenance{Postmaster: installerbinding.Process{PID: 49152}, SystemIdentifier: 88776655}}
	w := &installerWorkerFixture{f: f}
	ops := f.ops()
	ops.native = func(*durableconfig.Config) heldInstallerNative { f.event("native-holder"); return n }
	ops.worker = func(*installerStorageState) heldInstallerWorker { f.event("database-holder"); return w }
	return f, n, w, ops
}
func TestInstallerDatabasePureOriginalNativeBindingAndJoinOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, _, w, ops := installerDatabaseFixture(t)
	p, e := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops)
	if e != nil {
		t.Fatal(e)
	}
	want, _ := f.config.Values()
	if w.values != want || w.binding != (databaseworker.InstallerBinding{SystemIdentifier: 88776655, ListenerPID: 49152}) || !installerRoot(w.credentials, w.credentials) || w.ctx != p.local.state.lifetime.state.ctx || p.revalidate() != nil {
		t.Fatal("original native/route/identity binding lost")
	}
	copy := *p
	if p.close() != nil || copy.close() != nil || copy.revalidate() != errIdentityOwner {
		t.Fatal("copied database prefix revived")
	}
	expected := []string{"database-close", "native-close", "config-close", "targets-close-lock-last"}
	if len(f.events) < 4 {
		t.Fatal("missing release")
	}
	for i, e := range f.events[len(f.events)-4:] {
		if e != expected[i] {
			t.Fatal("outer authority released ahead of DB/native joins", f.events)
		}
	}
	requireLifetimeTerminal(t, p.local.state.lifetime, identityClosed)
}
func TestInstallerDatabasePureMissingOrChangedNativeSourcesRefuseBeforeWorker(t *testing.T) {
	for _, kind := range []string{"open", "missing-system-id", "missing-pid", "foreign-pid", "changed-root"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f, n, _, ops := installerDatabaseFixture(t)
			switch kind {
			case "open":
				n.openErr = installerbinding.ErrBinding
			case "missing-system-id":
				n.provenance.SystemIdentifier = 0
			case "missing-pid":
				n.provenance.Postmaster.PID = 0
			case "foreign-pid":
				n.provenance.Postmaster.PID = 2147483648
			case "changed-root":
				n.onOpen = f.changeGroups
			}
			p, e := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops)
			if p != nil || e != errIdentityOwner || countInstallerEvent(f, "database-open") != 0 || countInstallerEvent(f, "native-close") != 1 || countInstallerEvent(f, "targets-close-lock-last") != 1 {
				t.Fatal("missing native authority reached worker or leaked originals", e)
			}
		})
	}
}
func TestInstallerDatabasePureBusyRequiresJoinedCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, _, w, ops := installerDatabaseFixture(t)
	w.openErr = databaseworker.ErrBusy
	if p, e := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops); p != nil || e != databaseworker.ErrBusy || countInstallerEvent(f, "database-close") != 1 || countInstallerEvent(f, "native-close") != 1 || countInstallerEvent(f, "targets-close-lock-last") != 1 {
		t.Fatal("Busy escaped before confirmed cleanup", e)
	}
}
func TestInstallerDatabasePureNativeFailureAfterWorkerStopsBeforeRelease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, n, w, ops := installerDatabaseFixture(t)
	w.onOpen = func() { n.checkErr = installerbinding.ErrBinding }
	if p, e := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops); p != nil || e != errIdentityOwner || countInstallerEvent(f, "database-close") != 1 || countInstallerEvent(f, "native-close") != 1 {
		t.Fatal("late native change accepted or DB join omitted", e)
	}
}
func TestInstallerDatabasePureUncertainWorkerRetainsAllOuterCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, _, w, ops := installerDatabaseFixture(t)
	p, e := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { forgetIdentityShutdownFixture(p.local.state.lifetime.state) })
	w.closeErr = errors.New("unknown original child/server cleanup")
	if p.close() != errIdentityLifetimeShutdown || countInstallerEvent(f, "native-close") != 0 || countInstallerEvent(f, "config-close") != 0 || countInstallerEvent(f, "targets-close-lock-last") != 0 || p.local.state.native == nil || p.local.state.database == nil {
		t.Fatal("uncertain worker dropped outer lock/source custody")
	}
	w.closeErr = nil
	if p.close() != errIdentityLifetimeShutdown || countInstallerEvent(f, "database-close") != 1 {
		t.Fatal("late success retried original cleanup")
	}
}
func TestInstallerDatabasePureNativeCloseUncertaintyRetainsLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, n, _, ops := installerDatabaseFixture(t)
	p, e := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { forgetIdentityShutdownFixture(p.local.state.lifetime.state) })
	n.closeErr = installerbinding.ErrNativeCleanup
	if p.close() != errIdentityLifetimeShutdown || countInstallerEvent(f, "database-close") != 1 || countInstallerEvent(f, "native-close") != 1 || countInstallerEvent(f, "config-close") != 0 || countInstallerEvent(f, "targets-close-lock-last") != 0 {
		t.Fatal("native cleanup uncertainty released original lock")
	}
}

func TestInstallerDatabasePureUnknownAdmissionCannotReleaseOrRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, _, w, ops := installerDatabaseFixture(t)
	var original *installerStorageState
	ops.worker = func(s *installerStorageState) heldInstallerWorker { original = s; return w }
	w.openErr = databaseworker.ErrCleanup
	p, err := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops)
	if p != nil || err != errIdentityLifetimeShutdown || original == nil {
		t.Fatal("unknown original child admission was not terminal", err)
	}
	t.Cleanup(func() { forgetIdentityShutdownFixture(original.lifetime.state) })
	if countInstallerEvent(f, "database-close") != 0 || countInstallerEvent(f, "native-close") != 0 || countInstallerEvent(f, "config-close") != 0 || countInstallerEvent(f, "targets-close-lock-last") != 0 {
		t.Fatal("unknown admission resumed cleanup or released outer ownership")
	}
	other, _, _, newOps := installerDatabaseFixture(t)
	if next, e := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, newOps); next != nil || e != errIdentityLifetimeShutdown || len(other.events) != 0 {
		t.Fatal("shutdown debt admitted successor")
	}
}

type installerInstalledFixture struct {
	checks  int
	between func()
}

func (s *installerInstalledFixture) open(context.Context) error { return nil }
func (s *installerInstalledFixture) revalidate() error {
	s.checks++
	if s.between != nil {
		s.between()
	}
	return nil
}
func (*installerInstalledFixture) close() error { return nil }
func TestInstallerDatabasePureEveryHandoffIncludesOriginalNativeGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, n, _, ops := installerDatabaseFixture(t)
	p, err := admitInstallerDatabase(ctx, "/no-lookup/config-v1.json", nil, ops)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	installed := &installerInstalledFixture{}
	wrapper := &installerDatabaseSources{installed: installed, owner: p.local.state}
	if wrapper.revalidate() != nil || installed.checks != 1 {
		t.Fatal("concrete guard composition refused live originals")
	}
	installed.between = func() { n.checkErr = installerbinding.ErrBinding }
	if wrapper.revalidate() != errIdentityOwner || installed.checks != 2 {
		t.Fatal("native substitution during installed-image/socket guard accepted")
	}
	n.checkErr = nil
	foreign, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if wrapper.open(foreign) != errIdentityOwner {
		t.Fatal("substituted operation context admitted")
	}
}

func TestInstallerDatabasePureFixedEntryRejectsUnboundedContexts(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	long, stop := context.WithTimeout(context.Background(), time.Hour)
	defer stop()
	// The fixed native constructor must reject these in the common metadata
	// gate, before any native credential/source operation can be selected.
	for _, ctx := range []context.Context{nil, context.Background(), canceled, long} {
		if p, err := newInstallerDatabasePrefix(ctx, "/no-lookup/config-v1.json"); p != nil || err != errIdentityOwner {
			t.Fatal("invalid fixed entry reached native acquisition")
		}
	}
	for _, p := range []*installerDatabasePrefix{nil, {}} {
		if p.revalidate() != errIdentityOwner || p.close() != errIdentityOwner {
			t.Fatal("missing installer prefix admitted")
		}
	}
}
