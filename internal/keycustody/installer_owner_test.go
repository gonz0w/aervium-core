// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// All selected tests use these in-memory resources. No kernel credential query,
// filesystem/lock, child, driver, database, key or operator action is executed.
type installerFixture struct {
	mu                                                                sync.Mutex
	current                                                           localidentity.Credentials
	events                                                            []string
	when                                                              func(string)
	controlErr, storageErr, lockErr, controlCloseErr, storageCloseErr error
	config                                                            *durableconfig.Config
	selected                                                          durableconfig.Values
}
type installerFixtureControl struct{ f *installerFixture }
type installerFixtureStorage struct{ f *installerFixture }

func (f *installerFixture) event(name string) {
	f.mu.Lock()
	f.events = append(f.events, name)
	f.mu.Unlock()
	if f.when != nil {
		f.when(name)
	}
}
func (f *installerFixture) capture() (localidentity.Credentials, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.current
	c.Groups = slices.Clone(c.Groups)
	return c, nil
}
func (f *installerFixture) changeGroups() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.current.Groups = []uint32{0, 19}
}
func (f *installerFixture) ops() installerStorageOps {
	return installerStorageOps{root: f.capture, controls: func() heldControlSources { f.event("control-holder"); return &installerFixtureControl{f} }, storage: func() heldStorageSources { f.event("storage-holder"); return &installerFixtureStorage{f} }}
}
func (c *installerFixtureControl) openConfig(string) (*durableconfig.Config, error) {
	c.f.event("config-open")
	return c.f.config, c.f.controlErr
}
func (*installerFixtureControl) openKey(string, uint32) error {
	panic("root storage prefix must not open a key")
}
func (c *installerFixtureControl) revalidate() error { c.f.event("config-check"); return nil }
func (c *installerFixtureControl) close() error {
	c.f.event("config-close")
	return c.f.controlCloseErr
}
func (s *installerFixtureStorage) open(config *durableconfig.Config) error {
	s.f.selected, _ = config.Values()
	s.f.event("targets-open")
	return s.f.storageErr
}

func TestInstallerStoragePureReturnedConfigReplacementCannotRetarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := rootFixture(t)
	original, _ := f.config.Values()
	replacement, err := durableconfig.Parse([]byte(strings.ReplaceAll(fixtureConfig, "/state", "/replacement-state")))
	if err != nil {
		t.Fatal(err)
	}
	f.when = func(name string) {
		if name == "config-check" {
			*f.config = *replacement
		}
	}
	p, err := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops())
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	retained, retainErr := p.state.config.Values()
	if f.selected != original || retainErr != nil || retained != original {
		t.Fatal("retained returned Config pointer retargeted original installation")
	}
}
func (s *installerFixtureStorage) acquireEnvironmentLock() error {
	s.f.event("lock-attempt")
	return s.f.lockErr
}
func (s *installerFixtureStorage) revalidate() error { s.f.event("targets-check"); return nil }
func (s *installerFixtureStorage) close() error {
	s.f.event("targets-close-lock-last")
	return s.f.storageCloseErr
}
func rootFixture(t *testing.T) *installerFixture {
	t.Helper()
	return &installerFixture{current: localidentity.Credentials{Groups: []uint32{0, 18}}, config: helperConfig(t)}
}
func countInstallerEvent(f *installerFixture, name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, e := range f.events {
		if e == name {
			n++
		}
	}
	return n
}

func TestInstallerStoragePureInvalidMetadataAcquiresNothing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, env := range [][]string{{"PGHOST="}, {"PGUNKNOWN"}, {"PGPASSWORD=synthetic"}} {
		f := rootFixture(t)
		ops := f.ops()
		ops.root = func() (localidentity.Credentials, error) {
			t.Fatal("PG inheritance reached kernel capture")
			return localidentity.Credentials{}, errIdentityOwner
		}
		if p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", env, ops); p != nil || e != errIdentityOwner || len(f.events) != 0 {
			t.Fatal("PG configuration acquired sources")
		}
	}
	for _, c := range []localidentity.Credentials{{}, {Groups: []uint32{0, 0}}, {Groups: []uint32{1}}, {RealUID: 1, Groups: []uint32{0}}, {EffectiveGID: 1, Groups: []uint32{0}}, {Tainted: true, Groups: []uint32{0}}} {
		f := rootFixture(t)
		f.current = c
		if p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops()); p != nil || e != errIdentityOwner || len(f.events) != 0 {
			t.Fatal("mixed/non-root identity opened a source")
		}
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if p, e := newInstallerStoragePrefix(ctx, "/no-lookup/config-v1.json"); p != nil || e != errIdentityOwner {
			t.Fatal("unbounded entry reached native capture")
		}
	}
}

func TestInstallerStoragePureOriginalRootAndLockLifetime(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := rootFixture(t)
	p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops())
	if p == nil || e != nil || countInstallerEvent(f, "lock-attempt") != 1 || p.revalidate() != nil {
		t.Fatal("fixed root source composition", e)
	}
	copy := *p
	if p.close() != nil || copy.close() != nil || copy.revalidate() != errIdentityOwner || countInstallerEvent(f, "config-close") != 1 || countInstallerEvent(f, "targets-close-lock-last") != 1 {
		t.Fatal("copied prefix revived/released originals twice")
	}
	if f.events[len(f.events)-2] != "config-close" || f.events[len(f.events)-1] != "targets-close-lock-last" {
		t.Fatal("environment lock released before control custody")
	}
	requireLifetimeTerminal(t, p.state.lifetime, identityClosed)
}

func TestInstallerStoragePureCredentialChangeAtNativeBarrier(t *testing.T) {
	for _, barrier := range []string{"config-open", "targets-open", "lock-attempt", "targets-check"} {
		t.Run(barrier, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f := rootFixture(t)
			f.when = func(name string) {
				if name == barrier {
					f.changeGroups()
				}
			}
			p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops())
			if p != nil || e != errIdentityOwner || countInstallerEvent(f, "config-close") != 1 {
				t.Fatal("changed root entry admitted", e)
			}
			if barrier == "config-open" && countInstallerEvent(f, "storage-holder") != 0 {
				t.Fatal("changed entry reached targets")
			}
			if barrier == "targets-open" && countInstallerEvent(f, "lock-attempt") != 0 {
				t.Fatal("changed entry reached lock")
			}
		})
	}
}

func TestInstallerStoragePureCancelDuringLockCannotPublish(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := rootFixture(t)
	f.when = func(name string) {
		if name == "lock-attempt" {
			cancel()
		}
	}
	if p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops()); p != nil || e != errIdentityOwner || countInstallerEvent(f, "config-close") != 1 || countInstallerEvent(f, "targets-close-lock-last") != 1 {
		t.Fatal("late successful lock escaped original cancellation")
	}
}

func TestInstallerStoragePurePartialAndBusyCleanup(t *testing.T) {
	for _, stage := range []string{"config", "targets", "busy"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f := rootFixture(t)
			switch stage {
			case "config":
				f.controlErr = errors.New("partial config")
			case "targets":
				f.storageErr = errors.New("partial targets")
			case "busy":
				f.lockErr = errStorageBusy
			}
			p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops())
			if p != nil || e == nil || countInstallerEvent(f, "config-close") != 1 {
				t.Fatal("partial source leaked")
			}
			if stage != "config" && countInstallerEvent(f, "targets-close-lock-last") != 1 {
				t.Fatal("partial targets leaked")
			}
			if stage == "busy" && e != errStorageBusy {
				t.Fatal("confirmed cleanup lost Busy classification")
			}
		})
	}
}

func TestInstallerStoragePureUncertainCloseRetainsOriginalLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := rootFixture(t)
	p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { forgetIdentityShutdownFixture(p.state.lifetime.state) })
	f.controlCloseErr = errors.New("unknown original close")
	if p.close() != errIdentityLifetimeShutdown || p.state.controls == nil || p.state.storage == nil || countInstallerEvent(f, "targets-close-lock-last") != 0 {
		t.Fatal("unknown control cleanup dropped original lock")
	}
	f.controlCloseErr = nil
	if p.close() != errIdentityLifetimeShutdown || countInstallerEvent(f, "config-close") != 1 {
		t.Fatal("late success retried original cleanup")
	}
	other := rootFixture(t)
	if q, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, other.ops()); q != nil || e != errIdentityLifetimeShutdown || len(other.events) != 0 {
		t.Fatal("shutdown debt admitted successor")
	}
	requireLifetimeTerminal(t, p.state.lifetime, identityShutdown)
}

func TestInstallerStoragePureChangedRootInvalidatesCopies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := rootFixture(t)
	p, e := admitInstallerStorage(ctx, "/no-lookup/config-v1.json", nil, f.ops())
	if e != nil {
		t.Fatal(e)
	}
	copy := *p
	f.changeGroups()
	if p.revalidate() != errIdentityOwner || copy.close() != nil || countInstallerEvent(f, "config-close") != 1 || countInstallerEvent(f, "targets-close-lock-last") != 1 {
		t.Fatal("changed original root retained authority")
	}
	f.mu.Lock()
	f.current.Groups = []uint32{0, 18}
	f.mu.Unlock()
	if copy.revalidate() != errIdentityOwner {
		t.Fatal("restored credentials revived copied authority")
	}
}
