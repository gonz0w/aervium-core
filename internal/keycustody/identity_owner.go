// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"slices"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

var errIdentityOwner = errors.New("native identity owner rejected")

type identityRole uint8

const (
	identityWriter identityRole = iota + 1
	identityMigrator
)

// The isolated constructors bind kernel/source/installed-helper custody only.
// Private control constructors also retain config and writer-only key custody;
// neither constructor supplies target/lock/DB or startup/action authority.
// Copies share one lifetime; no selected name or reusable token is exposed.
type identityOwner struct{ state *identityOwnerState }
type identityOwnerState struct {
	lifetime          *identityLifetime
	sources           *IdentitySources
	plan              *localidentity.Plan
	initial           localidentity.Credentials
	role              identityRole
	executor          *helperExecutor
	controls          heldControlSources
	boundControl      bool
	storage           heldStorageSources
	storageRequested  bool
	storageReady      bool
	database          heldDatabaseWorker
	databaseRequested bool
	databaseReady     bool
	// Unexported disposable-fixture barriers; fixed constructors always use nil.
	hook func(*identityOwnerState, string)
}

func (identityOwner) String() string     { return "[native identity owner redacted]" }
func (o identityOwner) GoString() string { return o.String() }

func newWriterIdentityOwner(ctx context.Context, config *durableconfig.Config) (*identityOwner, error) {
	return admitIdentityOwner(ctx, config, identityWriter, nil)
}
func newMigratorIdentityOwner(ctx context.Context, config *durableconfig.Config) (*identityOwner, error) {
	return admitIdentityOwner(ctx, config, identityMigrator, nil)
}

// No supplied credentials, source paths/handles, helper, observations or guard.
// Parsed config is detached in this first stage; held configuration is #107.
func admitIdentityOwner(ctx context.Context, config *durableconfig.Config, role identityRole, hook func(*identityOwnerState, string)) (*identityOwner, error) {
	if ctx == nil || ctx.Err() != nil || (role != identityWriter && role != identityMigrator) {
		return nil, errIdentityOwner
	}
	v, err := config.Values()
	if err != nil {
		return nil, errIdentityOwner
	}
	if identityShutdownPending() {
		return nil, errIdentityLifetimeShutdown
	}
	initial, err := localidentity.CaptureCredentials()
	uid := v.Owners.WriterUID
	if role == identityMigrator {
		uid = v.Owners.MigratorUID
	}
	if err != nil || initial.Tainted || initial.RealUID == 0 || initial.RealUID != uid || initial.EffectiveUID != uid || initial.SavedUID != uid || ctx.Err() != nil {
		return nil, errIdentityOwner
	}
	s := &identityOwnerState{role: role, initial: initial, hook: hook}
	s.lifetime, err = newIdentityLifetime(ctx, func() error {
		if s.sources != nil {
			return s.sources.Close()
		}
		return nil
	})
	if err != nil {
		return nil, errIdentityOwner
	}
	work, err := s.lifetime.begin()
	if err != nil {
		return nil, ownerResult(s.lifetime.close())
	}
	failure := s.construct(work, config)
	if errors.Is(failure, errIdentitySourceRelease) || identityShutdownPending() {
		failure = errIdentityLifetimeShutdown
	}
	// Private fixture ordering only; both fixed constructors supply nil hooks.
	s.barrier("before-finish")
	if err = s.lifetime.finish(failure); err != nil {
		return nil, ownerResult(err)
	}
	return &identityOwner{state: s}, nil
}

func (s *identityOwnerState) barrier(point string) {
	if s.hook != nil {
		s.hook(s, point)
	}
}
func (s *identityOwnerState) construct(ctx context.Context, config *durableconfig.Config) error {
	s.barrier("before-source")
	if ctx.Err() != nil || s.checkControl() != nil {
		return errIdentityOwner
	}
	var err error
	s.sources, err = OpenIdentitySources()
	if err != nil {
		return err
	}
	s.barrier("after-source")
	inventory, err := s.sources.Inventory()
	if err != nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	s.plan, err = inventory.Plan(config)
	if err != nil || s.check(s.initial) != nil {
		return errIdentityOwner
	}
	s.executor = newHelperExecutor(s.guard)
	s.barrier("before-observe")
	observations, err := s.executor.observe(ctx, s.plan)
	if err != nil {
		return err
	}
	// A fresh source/kernel barrier follows the complete installed sequence.
	s.barrier("after-observe")
	if err = s.guard(); err != nil {
		return err
	}
	if s.plan.CheckObservations(observations) != nil {
		return errIdentityOwner
	}
	return nil
}

func (s *identityOwnerState) check(current localidentity.Credentials) error {
	if !slices.Equal(s.initial.Groups, current.Groups) {
		return errIdentityOwner
	}
	if s.role == identityWriter {
		return s.plan.CheckWriter(s.initial, current)
	}
	return s.plan.CheckMigrator(s.initial, current)
}

// Called only under the lifetime operation lock, never its state mutex. Source
// code does not call back into the owner. No caller can substitute this guard.
func (s *identityOwnerState) guard() error {
	s.barrier("before-guard")
	if identityShutdownPending() {
		return errIdentityLifetimeShutdown
	}
	if s.lifetime.state.ctx.Err() != nil || s.checkControl() != nil || s.checkStorage() != nil || s.checkDatabase() != nil || s.sources.Revalidate() != nil {
		return errIdentityOwner
	}
	current, err := localidentity.CaptureCredentials()
	if err != nil || s.check(current) != nil || s.checkControl() != nil || s.checkStorage() != nil || s.checkDatabase() != nil || s.lifetime.state.ctx.Err() != nil {
		return errIdentityOwner
	}
	return nil
}

func ownerResult(err error) error {
	if errors.Is(err, errIdentityLifetimeShutdown) {
		return errIdentityLifetimeShutdown
	}
	return errIdentityOwner
}

func (o *identityOwner) revalidate() error {
	if o == nil || o.state == nil {
		return errIdentityOwner
	}
	s := o.state
	if _, err := s.lifetime.begin(); err != nil {
		return ownerResult(err)
	}
	failure := s.guard()
	s.barrier("before-finish")
	returnError := s.lifetime.finish(failure)
	if returnError != nil {
		return ownerResult(returnError)
	}
	return nil
}
func (o *identityOwner) close() error {
	if o == nil || o.state == nil {
		return errIdentityOwner
	}
	if err := o.state.lifetime.close(); err != nil {
		return ownerResult(err)
	}
	return nil
}
