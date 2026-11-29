// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Pure original-source/query fakes only. No command is started, no installed
// account is read and no native source, crypto, database or child is executed.
type installerIdentityFixture struct {
	h                   *installerIdentity
	inventory           *localidentity.Inventory
	queries             [][]string
	deadlines           []time.Time
	attemptDeadline     time.Time
	root                localidentity.Credentials
	sourceErr, closeErr error
	closeCalls          int
	when                func(int)
	event               func(string)
}

func (f *installerIdentityFixture) Inventory() (*localidentity.Inventory, error) {
	return f.inventory, nil
}
func (f *installerIdentityFixture) Revalidate() error { return f.sourceErr }
func (f *installerIdentityFixture) Close() error {
	f.closeCalls++
	if f.event != nil {
		f.event("identity-close")
	}
	return f.closeErr
}
func installerIdentityPureFixture(t *testing.T) *installerIdentityFixture {
	t.Helper()
	inventory, err := localidentity.Parse([]byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS))
	if err != nil {
		t.Fatal(err)
	}
	f := &installerIdentityFixture{inventory: inventory, root: localidentity.Credentials{Groups: []uint32{0, 18}}}
	original := f.root
	original.Groups = slices.Clone(original.Groups)
	h := &installerIdentity{openSources: func() (installerIdentitySources, error) { return f, nil }, guardRoot: func() error {
		if !installerRoot(original, f.root) {
			return errIdentityOwner
		}
		return nil
	}}
	h.executor = func(guard func() error) *helperExecutor {
		f.attemptDeadline, _ = h.attempt.Deadline()
		e := newInstallerHelperExecutor(guard)
		e.query = func(ctx context.Context, args []string, d time.Time, reserve time.Duration) ([]byte, error) {
			j := len(f.queries)
			f.queries = append(f.queries, slices.Clone(args))
			f.deadlines = append(f.deadlines, d)
			if f.event != nil {
				f.event("identity-query")
			}
			if f.when != nil {
				f.when(j)
			}
			if !helperLive(ctx) || reserve <= 0 || reserve > helperCleanupReserve {
				return nil, errHelper
			}
			return slices.Clone(observation(fixtureObservations(), j)), nil
		}
		return e
	}
	f.h = h
	return f
}
func installerIdentityPureContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestInstallerIdentityPureExactSequenceOriginalRootAndMetadata(t *testing.T) {
	f := installerIdentityPureFixture(t)
	ctx := installerIdentityPureContext(t)
	if err := f.h.open(ctx, helperConfig(t)); err != nil {
		t.Fatal(err)
	}
	want, _ := fixturePlan(t).ObservationQueries()
	if len(f.queries) != 18 || !reflect.DeepEqual(f.queries, want[:]) {
		t.Fatal("fixed eighteen queries changed")
	}
	for _, d := range f.deadlines {
		if d != f.deadlines[0] || d.After(f.attemptDeadline) {
			t.Fatal("sequence renewed its whole budget")
		}
	}
	if f.h.ctx != ctx || f.h.attempt != nil || f.h.ctx.Err() != nil {
		t.Fatal("attempt replaced original lifetime")
	}
	uid, gid, err := f.h.writer()
	if uid != 101 || gid != 201 || err != nil {
		t.Fatal("installed private writer metadata lost")
	}
	if f.h.revalidate() != nil {
		t.Fatal("retained original sources refused")
	}
	if err := f.h.open(ctx, helperConfig(t)); err != errIdentityOwner || len(f.queries) != 18 {
		t.Fatal("admission replayed")
	}
	firstClose, secondClose := f.h.close(), f.h.close()
	if firstClose != nil || secondClose != nil || f.closeCalls != 1 {
		t.Fatal("original close not single")
	}
	if uid, gid, err = f.h.writer(); uid != 0 || gid != 0 || err != errIdentityOwner {
		t.Fatal("closed metadata revived")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", f.h, f.h), "writer_test") {
		t.Fatal("identity diagnostics exposed inventory")
	}
}
func TestInstallerIdentityPureEveryLookupFailureStopsAndNoPartialMetadata(t *testing.T) {
	for slot := 0; slot < 18; slot++ {
		t.Run(fmt.Sprint(slot), func(t *testing.T) {
			f := installerIdentityPureFixture(t)
			old := f.h.executor
			f.h.executor = func(g func() error) *helperExecutor {
				e := old(g)
				run := e.query
				e.query = func(ctx context.Context, a []string, d time.Time, r time.Duration) ([]byte, error) {
					b, err := run(ctx, a, d, r)
					if len(f.queries)-1 == slot {
						b = []byte("stale\n")
					}
					return b, err
				}
				return e
			}
			if f.h.open(installerIdentityPureContext(t), helperConfig(t)) != errIdentityOwner || len(f.queries) != slot+1 {
				t.Fatal("failed query admitted or later query launched")
			}
			if u, g, e := f.h.writer(); u != 0 || g != 0 || e != errIdentityOwner {
				t.Fatal("partial metadata escaped")
			}
			if f.h.close() != nil || f.closeCalls != 1 {
				t.Fatal("definite failed sequence did not close sources")
			}
		})
	}
}
func TestInstallerIdentityPureRootAndSourceChangesAreTerminal(t *testing.T) {
	for _, fault := range []string{"uid", "gid", "groups", "taint", "source", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			f := installerIdentityPureFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f.when = func(j int) {
				if j != 7 {
					return
				}
				switch fault {
				case "uid":
					f.root.SavedUID = 1
				case "gid":
					f.root.EffectiveGID = 1
				case "groups":
					f.root.Groups = []uint32{0}
				case "taint":
					f.root.Tainted = true
				case "source":
					f.sourceErr = errIdentityOwner
				case "cancel":
					cancel()
				}
			}
			if f.h.open(ctx, helperConfig(t)) != errIdentityOwner || len(f.queries) != 8 {
				t.Fatal("changed original sources/root admitted")
			}
			f.root = localidentity.Credentials{Groups: []uint32{0, 18}}
			f.sourceErr = nil
			if _, _, err := f.h.writer(); err != errIdentityOwner {
				t.Fatal("restoration revived failed sequence")
			}
			if f.h.close() != nil {
				t.Fatal("joined fake cleanup rejected")
			}
		})
	}
}
func TestInstallerIdentityPureConfigSnapshotPrecedesCallbacks(t *testing.T) {
	f := installerIdentityPureFixture(t)
	c := helperConfig(t)
	// Whole parsed value replacement is legal to callers. The original selected
	// config is frozen before the first source callback and must remain selected.
	changed := strings.Replace(fixtureConfig, "\"writer_uid\":101", "\"writer_uid\":900", 1)
	replacement, err := durableconfig.Parse([]byte(changed))
	if err != nil {
		t.Fatal(err)
	}
	originalOpen := f.h.openSources
	f.h.openSources = func() (installerIdentitySources, error) { *c = *replacement; return originalOpen() }
	if f.h.open(installerIdentityPureContext(t), c) != nil {
		t.Fatal("caller config alias retargeted original plan")
	}
	if uid, gid, err := f.h.writer(); uid != 101 || gid != 201 || err != nil {
		t.Fatal("owned config selection changed")
	}
	if f.h.close() != nil {
		t.Fatal("close failed")
	}
}
func TestInstallerIdentityPureUnknownHelperAndCloseRetainSources(t *testing.T) {
	for _, fault := range []string{"pending", "close"} {
		t.Run(fault, func(t *testing.T) {
			f := installerIdentityPureFixture(t)
			t.Cleanup(func() { forgetIdentityShutdownFixture(f.h) })
			if fault == "pending" {
				old := f.h.executor
				f.h.executor = func(g func() error) *helperExecutor {
					e := old(g)
					e.query = func(context.Context, []string, time.Time, time.Duration) ([]byte, error) {
						e.pending = make(chan helperResult)
						return nil, errHelperShutdown
					}
					return e
				}
				if f.h.open(installerIdentityPureContext(t), helperConfig(t)) != errIdentityLifetimeShutdown {
					t.Fatal("unknown helper cleanup lost")
				}
			} else {
				if f.h.open(installerIdentityPureContext(t), helperConfig(t)) != nil {
					t.Fatal("open failed")
				}
				f.closeErr = errIdentityOwner
			}
			firstClose, secondClose := f.h.close(), f.h.close()
			if firstClose != errIdentityLifetimeShutdown || secondClose != errIdentityLifetimeShutdown {
				t.Fatal("uncertain close not sticky")
			}
			want := 1
			if fault == "pending" {
				want = 0
			}
			if f.closeCalls != want {
				t.Fatal("sources released before helper join or retried close")
			}
			identityShutdownRoots.Lock()
			_, held := identityShutdownRoots.held[f.h]
			identityShutdownRoots.Unlock()
			if !held {
				t.Fatal("uncertain original state not strongly rooted")
			}
		})
	}
}
func TestInstallerIdentityPureIntegratedBeforeNativeAndWorker(t *testing.T) {
	f, _, _, ops := installerDatabaseFixture(t)
	identity := installerIdentityPureFixture(t)
	identity.event = f.event
	ops.identity = func(s *installerStorageState) heldInstallerIdentity {
		f.event("identity-holder")
		identity.h.guardRoot = s.guardIdentityBase
		return identity.h
	}
	p, err := admitInstallerDatabase(installerIdentityPureContext(t), "/no-lookup/config-v1.json", nil, ops)
	if err != nil {
		t.Fatal(err)
	}
	firstNative := slices.Index(f.events, "native-open")
	lastQuery := 0
	for j, e := range f.events {
		if e == "identity-query" {
			lastQuery = j
		}
	}
	if lastQuery == 0 || lastQuery >= firstNative || countInstallerEvent(f, "identity-query") != 18 {
		t.Fatal("native effect preceded complete installed observation")
	}
	if u, g, e := p.local.installedWriter(); u != 101 || g != 201 || e != nil {
		t.Fatal("guarded metadata unavailable")
	}
	if p.close() != nil {
		t.Fatal("integrated close failed")
	}
	dbClose, identityClose, configClose, lockClose := slices.Index(f.events, "database-close"), slices.Index(f.events, "identity-close"), slices.Index(f.events, "config-close"), slices.Index(f.events, "targets-close-lock-last")
	if !(dbClose < identityClose && identityClose < configClose && configClose < lockClose) {
		t.Fatal("original source/lock cleanup order changed")
	}
}
func TestInstallerIdentityPureRetainedMetadataFailsClosed(t *testing.T) {
	f := installerIdentityPureFixture(t)
	if f.h.open(installerIdentityPureContext(t), helperConfig(t)) != nil {
		t.Fatal("open failed")
	}
	f.sourceErr = errIdentityOwner
	if _, _, e := f.h.writer(); e != errIdentityOwner {
		t.Fatal("changed source exposed metadata")
	}
	f.sourceErr = nil
	if f.h.revalidate() != errIdentityOwner {
		t.Fatal("restored source revived holder")
	}
	if f.h.close() != nil {
		t.Fatal("close failed")
	}
	var nilHolder *installerIdentity
	if nilHolder.close() != errIdentityOwner || nilHolder.revalidate() != errIdentityOwner {
		t.Fatal("nil holder admitted")
	}
}
