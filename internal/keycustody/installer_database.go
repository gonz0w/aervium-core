// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"os"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/installerbinding"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Concrete native component only. Snapshot is detached metadata; the original
// component remains held and checked before/after every database handoff.
type heldInstallerNative interface {
	Open(context.Context) error
	Check() error
	Snapshot() (installerbinding.Provenance, error)
	Close() error
}
type heldInstallerWorker interface {
	openInstaller(context.Context, *durableconfig.Config, localidentity.Credentials, databaseworker.InstallerBinding) error
	revalidate(context.Context) error
	close() error
}

// This finite admission prefix still supplies no full catalog/storage/key/state
// or loaded-policy qualification and registers no provision/start/status caller.
type installerDatabasePrefix struct{ local *installerStoragePrefix }

func (installerDatabasePrefix) String() string     { return "[installer database prefix redacted]" }
func (p installerDatabasePrefix) GoString() string { return p.String() }

func newInstallerDatabasePrefix(ctx context.Context, path string) (*installerDatabasePrefix, error) {
	return admitInstallerDatabase(ctx, path, os.Environ(), installerStorageOps{
		root: localidentity.CaptureCredentials, controls: newHeldControlSources, storage: newHeldStorageSources, identity: newHeldInstallerIdentity,
		native: func(c *durableconfig.Config) heldInstallerNative { return installerbinding.NewNativeSources(c) }, worker: newHeldInstallerWorker,
	})
}
func admitInstallerDatabase(ctx context.Context, path string, env []string, ops installerStorageOps) (*installerDatabasePrefix, error) {
	if ops.native == nil || ops.worker == nil {
		return nil, errIdentityOwner
	}
	local, err := admitInstallerStorage(ctx, path, env, ops)
	if err != nil {
		return nil, err
	}
	s := local.state
	work, err := s.lifetime.begin()
	if err != nil {
		return nil, ownerResult(local.close())
	}
	failure := s.constructInstaller(work)
	if err = s.lifetime.finish(failure); err != nil {
		if errors.Is(failure, databaseworker.ErrBusy) && !errors.Is(err, errIdentityLifetimeShutdown) {
			return nil, databaseworker.ErrBusy
		}
		return nil, ownerResult(err)
	}
	return &installerDatabasePrefix{local: local}, nil
}

func (s *installerStorageState) constructInstaller(ctx context.Context) error {
	if s.guardSources() != nil || s.config == nil {
		return errIdentityOwner
	}
	// Fixed production entry always supplies the original-root identity holder.
	// Nil is reserved for historical isolated native/worker private test seams.
	if s.ops.identity != nil {
		s.identity = s.ops.identity(s)
		if s.identity == nil || s.guardSources() != nil {
			return errIdentityOwner
		}
		identityConfig := *s.config
		if err := s.identity.open(ctx, &identityConfig); err != nil {
			return err
		}
		s.identityReady = true
		if err := s.guardSources(); err != nil {
			return err
		}
	}
	owned := *s.config
	s.native = s.ops.native(&owned) // Root effect-free holder BEFORE Open.
	if s.native == nil || s.guardSources() != nil {
		return errIdentityOwner
	}
	if err := s.native.Open(ctx); err != nil {
		if errors.Is(err, installerbinding.ErrNativeCleanup) {
			return errIdentityLifetimeShutdown
		}
		return errIdentityOwner
	}
	s.nativeReady = true
	if err := s.guardSources(); err != nil {
		return err
	}
	provenance, err := s.native.Snapshot()
	if err != nil || provenance.SystemIdentifier == 0 || provenance.Postmaster.PID == 0 || provenance.Postmaster.PID > 2147483647 || s.guardSources() != nil {
		return errIdentityOwner
	}
	s.database = s.ops.worker(s) // Own partial child/pipes/sources before acquisition.
	if s.database == nil || s.guardSources() != nil {
		return errIdentityOwner
	}
	configCopy := *s.config
	binding := databaseworker.InstallerBinding{SystemIdentifier: provenance.SystemIdentifier, ListenerPID: provenance.Postmaster.PID}
	if err = s.database.openInstaller(ctx, &configCopy, s.initial, binding); err != nil {
		if errors.Is(err, databaseworker.ErrCleanup) {
			return errIdentityLifetimeShutdown
		}
		return err
	}
	s.databaseReady = true
	return s.guard()
}
func (p *installerDatabasePrefix) revalidate() error {
	if p == nil || p.local == nil || p.local.state == nil || !p.local.state.nativeReady || !p.local.state.databaseReady {
		return errIdentityOwner
	}
	return p.local.revalidate()
}
func (p *installerDatabasePrefix) close() error {
	if p == nil || p.local == nil || p.local.state == nil {
		return errIdentityOwner
	}
	s := p.local.state
	// Graceful unlock/join uses the ORIGINAL live action, before cancellation.
	if _, err := s.lifetime.begin(); err == nil {
		var failure error
		if s.database == nil || s.database.close() != nil {
			failure = errIdentityLifetimeShutdown
		}
		if err = s.lifetime.finish(failure); err != nil {
			return ownerResult(err)
		}
	}
	return p.local.close()
}
