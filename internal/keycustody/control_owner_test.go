// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// A local resource seam exercises the real shared owner/lifetime ordering. It
// opens no path, generates/reads no key and supplies no native acceptance proof.
type fixtureControls struct {
	checks             atomic.Int32
	closes             atomic.Int32
	checkErr, closeErr error
}

func (*fixtureControls) openConfig(string) (*durableconfig.Config, error) {
	return nil, errIdentityOwner
}
func (*fixtureControls) openKey(string, uint32) error { panic("portable lifetime must not open a key") }
func (f *fixtureControls) revalidate() error          { f.checks.Add(1); return f.checkErr }
func (f *fixtureControls) close() error               { f.closes.Add(1); return f.closeErr }

func TestControlOwnerInvalid(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, canceled} {
		for _, create := range []func(context.Context, string) (*identityOwner, error){newWriterControlOwner, newMigratorControlOwner} {
			if o, err := create(ctx, "/no-lookup/config-v1.json"); o != nil || err != errIdentityOwner {
				t.Fatal("invalid lifetime admitted held control")
			}
		}
	}
	called := false
	if o, err := admitControlOwner(context.Background(), "/no-lookup/config-v1.json", 0, func(*identityOwnerState, string) { called = true }); o != nil || err != errIdentityOwner || called {
		t.Fatal("invalid fixed role acquired resources")
	}
	if (&identityOwnerState{boundControl: true}).checkControl() != errIdentityOwner {
		t.Fatal("missing held source admitted")
	}
}

func TestControlFaultInvalidatesSharedIdentityLifetime(t *testing.T) {
	controls := &fixtureControls{checkErr: errors.New("source changed")}
	s := &identityOwnerState{controls: controls, boundControl: true}
	s.lifetime = fixtureLifetime(t, context.Background(), s.releaseCustody)
	beginLifetime(t, s.lifetime)
	if s.lifetime.finish(nil) != nil {
		t.Fatal("lifetime setup")
	}
	o := &identityOwner{state: s}
	copy := *o
	// The held control failure must reject before accessing identity sources or
	// kernel credentials; both are deliberately absent in this host-only case.
	if o.revalidate() != errIdentityOwner {
		t.Fatal("substituted control admitted")
	}
	if controls.checks.Load() != 1 || controls.closes.Load() != 1 || s.controls != nil {
		t.Fatal("failed guard lost original held-source cleanup")
	}
	controls.checkErr = nil
	if copy.revalidate() != errIdentityOwner || copy.close() != nil || controls.closes.Load() != 1 {
		t.Fatal("restored source or copied owner revived authority")
	}
	requireLifetimeTerminal(t, s.lifetime, identityClosed)
}

func TestControlCleanupUncertaintyRetainsOriginalOwner(t *testing.T) {
	controls := &fixtureControls{closeErr: errors.New("close outcome unknown")}
	s := &identityOwnerState{controls: controls, boundControl: true}
	s.lifetime = fixtureLifetime(t, context.Background(), s.releaseCustody)
	beginLifetime(t, s.lifetime)
	if s.lifetime.finish(nil) != nil {
		t.Fatal("lifetime setup")
	}
	o := &identityOwner{state: s}
	if o.close() != errIdentityLifetimeShutdown || s.controls != controls || controls.closes.Load() != 1 {
		t.Fatal("uncertain release dropped retained control")
	}
	identityShutdownRoots.Lock()
	_, rooted := identityShutdownRoots.held[s.lifetime.state]
	identityShutdownRoots.Unlock()
	if !rooted {
		t.Fatal("unpublished shared state lost process root")
	}
	for _, create := range []func(context.Context, string) (*identityOwner, error){newWriterControlOwner, newMigratorControlOwner} {
		if next, err := create(context.Background(), "/no-lookup/config-v1.json"); next != nil || err != errIdentityLifetimeShutdown {
			t.Fatal("shutdown debt admitted another controlled owner")
		}
	}
	controls.closeErr = nil
	if o.close() != errIdentityLifetimeShutdown || controls.closes.Load() != 1 {
		t.Fatal("late outcome retried original close")
	}
	requireLifetimeTerminal(t, s.lifetime, identityShutdown)
}

func TestControlCancellationWaitsForOriginalOperation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	controls := &fixtureControls{}
	s := &identityOwnerState{controls: controls, boundControl: true}
	s.lifetime = fixtureLifetime(t, ctx, s.releaseCustody)
	work := beginLifetime(t, s.lifetime)
	cancel()
	<-work.Done()
	if controls.closes.Load() != 0 || s.controls != controls {
		t.Fatal("cancellation released custody before operation completion")
	}
	if s.lifetime.finish(nil) != errIdentityLifetime {
		t.Fatal("late operation admitted")
	}
	if controls.closes.Load() != 1 || s.controls != nil {
		t.Fatal("joined cancellation failed to release original custody")
	}
	requireLifetimeTerminal(t, s.lifetime, identityClosed)
}
