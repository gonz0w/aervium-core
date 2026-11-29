// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/installerbinding"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// This separate root prefix holds only config, configured targets and the
// original environment lock. It grants no DB/installer/key authority. It cannot
// be passed as a writer/migrator owner or register an operator command.
type installerStoragePrefix struct{ state *installerStorageState }

type installerStorageState struct {
	lifetime      *identityLifetime
	initial       localidentity.Credentials
	config        *durableconfig.Config
	ops           installerStorageOps
	controls      heldControlSources
	storage       heldStorageSources
	controlReady  bool
	storageReady  bool
	identity      heldInstallerIdentity
	identityReady bool
	publisher     *installerPublisher
	native        heldInstallerNative
	nativeReady   bool
	database      heldInstallerWorker
	databaseReady bool
}

// Native bindings are fixed below. Substitutions are private, in-memory test
// seams; neither callers nor configuration can supply credentials or holders.
type installerStorageOps struct {
	root     func() (localidentity.Credentials, error)
	controls func() heldControlSources
	storage  func() heldStorageSources
	identity func(*installerStorageState) heldInstallerIdentity
	native   func(*durableconfig.Config) heldInstallerNative
	worker   func(*installerStorageState) heldInstallerWorker
}

func (installerStoragePrefix) String() string     { return "[installer storage prefix redacted]" }
func (p installerStoragePrefix) GoString() string { return p.String() }

func newInstallerStoragePrefix(ctx context.Context, path string) (*installerStoragePrefix, error) {
	return admitInstallerStorage(ctx, path, os.Environ(), installerStorageOps{
		root: localidentity.CaptureCredentials, controls: newHeldControlSources, storage: newHeldStorageSources,
		native: func(c *durableconfig.Config) heldInstallerNative { return installerbinding.NewNativeSources(c) }, worker: newHeldInstallerWorker,
	})
}

func admitInstallerStorage(ctx context.Context, path string, environment []string, ops installerStorageOps) (*installerStoragePrefix, error) {
	if databaseAdmission(ctx, environment) != nil || ops.root == nil || ops.controls == nil || ops.storage == nil {
		return nil, errIdentityOwner
	}
	if identityShutdownPending() {
		return nil, errIdentityLifetimeShutdown
	}
	initial, err := ops.root()
	if err != nil || !installerRoot(initial, initial) || ctx.Err() != nil {
		return nil, errIdentityOwner
	}
	initial.Groups = slices.Clone(initial.Groups)
	s := &installerStorageState{initial: initial, ops: ops}
	s.lifetime, err = newIdentityLifetime(ctx, s.releaseCustody)
	if err != nil {
		return nil, errIdentityOwner
	}
	work, err := s.lifetime.begin()
	if err != nil {
		return nil, ownerResult(s.lifetime.close())
	}
	failure := s.construct(work, path)
	if identityShutdownPending() {
		failure = errIdentityLifetimeShutdown
	}
	if err = s.lifetime.finish(failure); err != nil {
		if errors.Is(failure, errStorageBusy) && !errors.Is(err, errIdentityLifetimeShutdown) {
			return nil, errStorageBusy
		}
		return nil, ownerResult(err)
	}
	return &installerStoragePrefix{state: s}, nil
}

// Kernel triplets alone do not prove original entry. Every guard also binds the
// unchanged bounded canonical group set, including primary GID zero first.
func installerRoot(initial, current localidentity.Credentials) bool {
	for _, c := range []localidentity.Credentials{initial, current} {
		if c.Tainted || c.RealUID != 0 || c.EffectiveUID != 0 || c.SavedUID != 0 ||
			c.RealGID != 0 || c.EffectiveGID != 0 || c.SavedGID != 0 || len(c.Groups) == 0 || len(c.Groups) > localidentity.MaxLines || c.Groups[0] != 0 {
			return false
		}
		for i, gid := range c.Groups {
			if gid > 2147483647 || i > 0 && gid <= c.Groups[i-1] {
				return false
			}
		}
	}
	return slices.Equal(initial.Groups, current.Groups)
}

func (s *installerStorageState) guard() error {
	if err := s.guardPublicationBase(); err != nil {
		return err
	}
	if s.publisher != nil && s.publisher.revalidate() != nil {
		return errInstallerPublish
	}
	return s.guardPublicationBase()
}

func (s *installerStorageState) guardPublicationBase() error {
	if err := s.guardSources(); err != nil {
		return err
	}
	if s.databaseReady && (s.database == nil || s.database.revalidate(s.lifetime.state.ctx) != nil) {
		return errIdentityOwner
	}
	return nil
}

func (s *installerStorageState) guardSources() error {
	if err := s.guardIdentityBase(); err != nil {
		return err
	}
	if s.identityReady && (s.identity == nil || s.identity.revalidate() != nil) {
		return errIdentityOwner
	}
	if s.nativeReady && (s.native == nil || s.native.Check() != nil) {
		return errIdentityOwner
	}
	return s.guardIdentityBase()
}

func (s *installerStorageState) guardIdentityBase() error {
	if identityShutdownPending() {
		return errIdentityLifetimeShutdown
	}
	if s.lifetime == nil || s.lifetime.state == nil || s.lifetime.state.ctx.Err() != nil || s.ops.root == nil {
		return errIdentityOwner
	}
	current, err := s.ops.root()
	if err != nil || !installerRoot(s.initial, current) || s.lifetime.state.ctx.Err() != nil {
		return errIdentityOwner
	}
	if s.controlReady && (s.controls == nil || s.controls.revalidate() != nil) {
		return errIdentityOwner
	}
	if s.storageReady && (s.storage == nil || s.storage.revalidate() != nil) {
		return errStorageAdmission
	}
	// Capture again AFTER every complete retained-source/lock operation. A root
	// credential change during a successful source callback cannot be accepted.
	current, err = s.ops.root()
	if err != nil || !installerRoot(s.initial, current) || s.lifetime.state.ctx.Err() != nil {
		return errIdentityOwner
	}
	return nil
}

func (s *installerStorageState) construct(ctx context.Context, path string) error {
	if s.guard() != nil {
		return errIdentityOwner
	}
	// Root partial holders in the original shared lifetime before first open.
	s.controls = s.ops.controls()
	if s.controls == nil || s.guard() != nil {
		return errIdentityOwner
	}
	config, err := s.controls.openConfig(path)
	if err != nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	if _, err = config.Values(); err != nil {
		return errIdentityOwner
	}
	// Freeze before any subsequent guard invokes credential/source callbacks.
	// Even a valid replacement through the returned pointer cannot retarget us.
	owned := *config
	s.config = &owned
	s.controlReady = true
	if err = s.guard(); err != nil {
		return err
	}
	s.storage = s.ops.storage()
	if s.storage == nil || s.guard() != nil {
		return errStorageAdmission
	}
	targetConfig := owned // A downstream holder never receives our retained selection.
	if err = s.storage.open(&targetConfig); err != nil {
		return err
	}
	if err = s.guard(); err != nil {
		return err
	}
	if err = s.storage.acquireEnvironmentLock(); err != nil {
		return err
	}
	s.storageReady = true
	return s.guard()
}

func (s *installerStorageState) releaseCustody() error {
	// Original unlock/connection/child/pipe joins precede ALL native and outer
	// source releases. Any uncertainty retains the entire original lock chain.
	if s.database != nil {
		if s.database.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.database = nil
	}
	if s.native != nil {
		if s.native.Close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.native = nil
	}
	if s.publisher != nil {
		if s.publisher.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.publisher = nil
	}
	if s.identity != nil {
		if s.identity.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.identity = nil
	}
	// The shared lifetime joins any in-flight source operation first. Release
	// control custody before the original target holder's lock-last cleanup.
	if s.controls != nil {
		if s.controls.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.controls = nil
	}
	if s.storage != nil {
		if s.storage.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.storage = nil
	}
	s.config = nil
	return nil
}

func (p *installerStoragePrefix) revalidate() error {
	if p == nil || p.state == nil || !p.state.storageReady || !p.state.controlReady {
		return errIdentityOwner
	}
	s := p.state
	if _, err := s.lifetime.begin(); err != nil {
		return ownerResult(err)
	}
	return ownerResultOrNil(s.lifetime.finish(s.guard()))
}

func (p *installerStoragePrefix) close() error {
	if p == nil || p.state == nil {
		return errIdentityOwner
	}
	return ownerResultOrNil(p.state.lifetime.close())
}

func ownerResultOrNil(err error) error {
	if err == nil {
		return nil
	}
	return ownerResult(err)
}
