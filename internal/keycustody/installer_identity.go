// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Installed identity metadata remains private to the original root owner. It
// cannot be substituted for writer kernel admission or native qualification.
type heldInstallerIdentity interface {
	open(context.Context, *durableconfig.Config) error
	revalidate() error
	writer() (uint32, uint32, error)
	close() error
}

type installerIdentitySources interface {
	Inventory() (*localidentity.Inventory, error)
	Revalidate() error
	Close() error
}

type installerIdentity struct {
	mu                     sync.Mutex
	ctx                    context.Context
	attempt                context.Context
	guardRoot              func() error
	openSources            func() (installerIdentitySources, error)
	executor               func(func() error) *helperExecutor
	sources                installerIdentitySources
	helper                 *helperExecutor
	plan                   *localidentity.Plan
	uid, gid               uint32
	started, ready, closed bool
	closeErr               error
}

func (*installerIdentity) String() string     { return "[installer identity redacted]" }
func (s *installerIdentity) GoString() string { return s.String() }

// Effect-free: caller roots this holder before opening any original source.
func newHeldInstallerIdentity(s *installerStorageState) heldInstallerIdentity {
	return &installerIdentity{guardRoot: s.guardIdentityBase,
		openSources: func() (installerIdentitySources, error) { return OpenIdentitySources() },
		executor:    newInstallerHelperExecutor}
}

func (s *installerIdentity) open(ctx context.Context, config *durableconfig.Config) error {
	if s == nil {
		return errIdentityOwner
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.closed || !helperLive(ctx) || s.guardRoot == nil || s.openSources == nil || s.executor == nil {
		return errIdentityOwner
	}
	s.started, s.ctx = true, ctx
	work, cancel := context.WithTimeout(ctx, installerIdentityBudget)
	defer cancel()
	s.attempt = work
	defer func() { s.attempt = nil }()
	// Freeze before source/credential callbacks can replace the caller's config.
	if _, err := config.Values(); err != nil {
		return errIdentityOwner
	}
	owned := *config
	if s.guardRoot() != nil || !helperLive(work) {
		return errIdentityOwner
	}
	var err error
	s.sources, err = s.openSources()
	if err != nil {
		if errors.Is(err, errIdentitySourceRelease) {
			s.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(s)
			return s.closeErr
		}
		return errIdentityOwner
	}
	if s.sources == nil || s.guardLocked() != nil {
		return errIdentityOwner
	}
	i, err := s.sources.Inventory()
	if err != nil || s.guardLocked() != nil {
		return errIdentityOwner
	}
	s.plan, err = i.Plan(&owned)
	if err != nil || s.guardLocked() != nil {
		return errIdentityOwner
	}
	s.helper = s.executor(s.guardLocked)
	if s.helper == nil {
		return errIdentityOwner
	}
	observed, err := s.helper.observe(work, s.plan)
	if err != nil {
		if errors.Is(err, errHelperShutdown) {
			s.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(s)
			return s.closeErr
		}
		return errIdentityOwner
	}
	if s.guardLocked() != nil || s.plan.CheckObservations(observed) != nil {
		return errIdentityOwner
	}
	want, err := s.plan.Expectations()
	if err != nil || want.Writer.UID == 0 || want.Writer.PrimaryGID == 0 || s.guardLocked() != nil {
		return errIdentityOwner
	}
	s.uid, s.gid, s.ready = want.Writer.UID, want.Writer.PrimaryGID, true
	return nil
}

// Called under this holder's mutex and the original owner operation. This base
// guard deliberately excludes the outer identity/native/DB stages to avoid a
// callback cycle; the enclosing owner separately checks every admitted stage.
func (s *installerIdentity) guardLocked() error {
	live := func() bool {
		return !s.closed && s.closeErr == nil && helperLive(s.ctx) && (s.attempt == nil || helperLive(s.attempt))
	}
	if !live() || s.guardRoot == nil || s.sources == nil {
		return errIdentityOwner
	}
	if err := s.guardRoot(); err != nil {
		return err
	}
	if !live() || s.sources.Revalidate() != nil || !live() {
		return errIdentityOwner
	}
	if err := s.guardRoot(); err != nil {
		return err
	}
	if !live() {
		return errIdentityOwner
	}
	return nil
}

func (s *installerIdentity) revalidate() error {
	if s == nil {
		return errIdentityOwner
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		return errIdentityOwner
	}
	work, cancel := context.WithTimeout(s.ctx, installerIdentityBudget)
	defer cancel()
	s.attempt = work
	defer func() { s.attempt = nil }()
	if !s.ready || s.guardLocked() != nil {
		s.ready = false
		s.uid, s.gid = 0, 0
		return errIdentityOwner
	}
	return nil
}

func (s *installerIdentity) writer() (uint32, uint32, error) {
	if s == nil {
		return 0, 0, errIdentityOwner
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		return 0, 0, errIdentityOwner
	}
	work, cancel := context.WithTimeout(s.ctx, installerIdentityBudget)
	defer cancel()
	s.attempt = work
	defer func() { s.attempt = nil }()
	if !s.ready || s.guardLocked() != nil {
		s.ready = false
		s.uid, s.gid = 0, 0
		return 0, 0, errIdentityOwner
	}
	return s.uid, s.gid, nil
}

func (s *installerIdentity) close() error {
	if s == nil {
		return errIdentityOwner
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed, s.ready, s.uid, s.gid = true, false, 0, 0
	// An uncertain original helper wait cannot release sources, even if a late
	// result becomes available. The original lifetime remains strongly rooted.
	if s.helper != nil {
		s.helper.mu.Lock()
		pending := s.helper.pending != nil
		s.helper.mu.Unlock()
		if pending {
			s.closeErr = errIdentityLifetimeShutdown
		}
	}
	if s.closeErr == nil && s.sources != nil && s.sources.Close() != nil {
		s.closeErr = errIdentityLifetimeShutdown
	}
	if s.closeErr != nil {
		retainIdentityShutdown(s)
		return s.closeErr
	}
	s.sources, s.plan, s.helper, s.ctx = nil, nil, nil, nil
	return nil
}

// Metadata is available only while the original root/config/targets/identity
// custody remains guarded. This is not a writer-owner or publishing permission.
func (p *installerStoragePrefix) installedWriter() (uint32, uint32, error) {
	if p == nil || p.state == nil {
		return 0, 0, errIdentityOwner
	}
	s := p.state
	if _, err := s.lifetime.begin(); err != nil {
		return 0, 0, ownerResult(err)
	}
	var uid, gid uint32
	failure := s.guard()
	if failure == nil {
		if !s.identityReady || s.identity == nil {
			failure = errIdentityOwner
		} else {
			uid, gid, failure = s.identity.writer()
		}
	}
	if failure == nil {
		failure = s.guard()
	}
	if err := s.lifetime.finish(failure); err != nil {
		return 0, 0, ownerResult(err)
	}
	return uid, gid, nil
}

// Keep the one whole-sequence dependency budget visible beside this root-only
// composition. The helper owns its existing termination reserve inside it.
const installerIdentityBudget = 5 * time.Second
