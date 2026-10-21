// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// These resources exercise the actual shared owner lifetime, never filesystem,
// flock, key, credential or database effects. They are not native acceptance.
type fixtureStorage struct {
	checks, closes     atomic.Int32
	checkErr, closeErr error
	controls           *fixtureControls
}

func (*fixtureStorage) open(*durableconfig.Config) error {
	panic("no native storage admission in portable test")
}
func (*fixtureStorage) acquireEnvironmentLock() error { panic("no flock in portable test") }
func (f *fixtureStorage) revalidate() error           { f.checks.Add(1); return f.checkErr }
func (f *fixtureStorage) close() error {
	if f.controls != nil && f.controls.closes.Load() != 1 {
		panic("file lock released before controls")
	}
	f.closes.Add(1)
	return f.closeErr
}

func TestStoragePrefixInvalid(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, canceled} {
		if p, err := newWriterStoragePrefix(ctx, "/no-lookup/config-v1.json"); p != nil || err != errIdentityOwner {
			t.Fatal("invalid context acquired storage")
		}
	}
	if p, err := admitOwnedControl(context.Background(), "/no-lookup/config-v1.json", identityMigrator, true, nil); p != nil || err != errStorageAdmission {
		t.Fatal("migrator admitted writer storage")
	}
	if (&storagePrefix{}).revalidate() != errStorageAdmission {
		t.Fatal("missing prefix admitted")
	}
	if (&identityOwnerState{storageReady: true}).checkStorage() != errStorageAdmission {
		t.Fatal("missing original locked holder admitted")
	}
}

func TestStorageFaultInvalidatesOriginalLifetime(t *testing.T) {
	controls := &fixtureControls{}
	storage := &fixtureStorage{controls: controls, checkErr: errors.New("changed original anchor")}
	s := &identityOwnerState{controls: controls, boundControl: true, storage: storage, storageRequested: true, storageReady: true}
	s.lifetime = fixtureLifetime(t, context.Background(), s.releaseCustody)
	beginLifetime(t, s.lifetime)
	if s.lifetime.finish(nil) != nil {
		t.Fatal("setup")
	}
	p := &storagePrefix{owner: &identityOwner{state: s}}
	copy := *p
	// The changed storage must reject before absent identity/kernel sources.
	if p.revalidate() != errIdentityOwner || storage.checks.Load() != 1 || storage.closes.Load() != 1 || s.storage != nil || s.controls != nil {
		t.Fatal("fault failed to join and release original custody")
	}
	storage.checkErr = nil
	if copy.revalidate() != errIdentityOwner || copy.close() != nil || storage.closes.Load() != 1 {
		t.Fatal("restored anchor/copied prefix revived lifetime")
	}
	requireLifetimeTerminal(t, s.lifetime, identityClosed)
}

func TestStorageCancellationKeepsLockUntilOperationJoins(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	controls := &fixtureControls{}
	storage := &fixtureStorage{controls: controls}
	s := &identityOwnerState{controls: controls, storage: storage, storageRequested: true, storageReady: true}
	s.lifetime = fixtureLifetime(t, ctx, s.releaseCustody)
	work := beginLifetime(t, s.lifetime)
	cancel()
	<-work.Done()
	if storage.closes.Load() != 0 || controls.closes.Load() != 0 {
		t.Fatal("cancel dropped active original lock")
	}
	if s.lifetime.finish(nil) != errIdentityLifetime || storage.closes.Load() != 1 || controls.closes.Load() != 1 {
		t.Fatal("cancel failed to join before ordered release")
	}
	requireLifetimeTerminal(t, s.lifetime, identityClosed)
}

func TestStorageCleanupUncertaintyRetainsLock(t *testing.T) {
	for _, uncertainControl := range []bool{true, false} {
		t.Run(map[bool]string{true: "control", false: "storage"}[uncertainControl], func(t *testing.T) {
			controls := &fixtureControls{}
			storage := &fixtureStorage{controls: controls}
			if uncertainControl {
				controls.closeErr = errors.New("unknown control close")
			} else {
				storage.closeErr = errors.New("unknown storage close")
			}
			s := &identityOwnerState{controls: controls, storage: storage, storageRequested: true, storageReady: true}
			s.lifetime = fixtureLifetime(t, context.Background(), s.releaseCustody)
			beginLifetime(t, s.lifetime)
			if s.lifetime.finish(nil) != nil {
				t.Fatal("setup")
			}
			p := &storagePrefix{owner: &identityOwner{state: s}}
			if p.close() != errIdentityLifetimeShutdown || s.storage != storage {
				t.Fatal("uncertain release lost lock root")
			}
			expected := int32(1)
			if uncertainControl {
				expected = 0
			}
			if storage.closes.Load() != expected {
				t.Fatal("lock released ahead of unconfirmed source")
			}
			if next, err := newWriterStoragePrefix(context.Background(), "/no-lookup/config-v1.json"); next != nil || err != errIdentityLifetimeShutdown {
				t.Fatal("cleanup debt admitted successor")
			}
			controls.closeErr = nil
			storage.closeErr = nil
			if p.close() != errIdentityLifetimeShutdown || storage.closes.Load() != expected {
				t.Fatal("retried original close after uncertainty")
			}
			requireLifetimeTerminal(t, s.lifetime, identityShutdown)
		})
	}
}
