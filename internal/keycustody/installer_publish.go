// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

var errInstallerPublish = errors.New("installer artifact publication rejected; preserve original artifacts")

type installerArtifact uint8

const (
	installerKey installerArtifact = iota
	installerProfile
)

// These are fixed file operations, not key durability, COMMIT or publication
// permission callbacks. Only the original root producer may sequence them.
type installerPublishFiles interface {
	preflight(context.Context) error
	create(context.Context, installerArtifact, []byte) error
	revalidate(context.Context) error
	close() error
}

type installerPublisher struct {
	mu                                              sync.Mutex
	ctx                                             context.Context
	guard                                           func() error
	files                                           installerPublishFiles
	started, keyReady, profileReady, failed, closed bool
	closeErr                                        error
}

func (*installerPublisher) String() string     { return "[installer artifacts redacted]" }
func (p *installerPublisher) GoString() string { return p.String() }

// No source/callback/UID/key is supplied by a product caller. The compiled null
// catalog gate refuses BEFORE metadata access or any file acquisition. The
// finite original producer is not registered as an operator command.
func prepareInstallerPublication(owner *installerStoragePrefix) error {
	if !databaseworker.DurableActivationAvailable() || owner == nil || owner.state == nil {
		return errInstallerPublish
	}
	s := owner.state
	if s.publisher != nil || !s.identityReady || !s.databaseReady {
		return errInstallerPublish
	}
	ctx, err := s.lifetime.begin()
	if err != nil {
		return ownerResult(err)
	}
	failure := prepareInstallerPublicationOwned(s, ctx)
	return ownerResultOrNil(s.lifetime.finish(failure))
}

// Fixed producer composition under its already-held original lifetime operation.
func prepareInstallerPublicationOwned(s *installerStorageState, ctx context.Context) error {
	if !databaseworker.DurableActivationAvailable() || s == nil || s.lifetime == nil || s.lifetime.state == nil || ctx != s.lifetime.state.ctx || s.publisher != nil || !s.identityReady || !s.databaseReady {
		return errInstallerPublish
	}
	failure := s.guard()
	var uid, gid uint32
	if failure == nil {
		uid, gid, failure = s.identity.writer()
	}
	if failure == nil {
		owned := *s.config
		s.publisher = &installerPublisher{ctx: ctx, guard: s.guardPublicationBase, files: newInstallerPublishFiles(s.storage, &owned, s.initial, uid, gid)}
		failure = s.publisher.preflight()
	}
	return failure
}

func (p *installerPublisher) preflight() error {
	if p == nil {
		return errInstallerPublish
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started || p.closed || p.failed || p.files == nil || p.guard == nil || !helperLive(p.ctx) {
		return errInstallerPublish
	}
	p.started = true
	return p.runLocked(func(ctx context.Context) error { return p.files.preflight(ctx) })
}

// Lower private file phases consume canonical owned bytes only. Neither this
// method nor its return value grants registration/Seal/COMMIT authority. The
// root producer must positively establish native/catalog emptiness first.
func (p *installerPublisher) key(ring *secretformat.KeyRing) error {
	if p == nil {
		return errInstallerPublish
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started || p.keyReady || p.failed || p.closed {
		return errInstallerPublish
	}
	b, err := ring.Encode()
	if err != nil {
		return p.rejectLocked()
	}
	defer clear(b)
	return p.runLocked(func(ctx context.Context) error {
		if err := p.files.create(ctx, installerKey, b); err != nil {
			return err
		}
		p.keyReady = true
		return nil
	})
}

// File mechanism only: the fixed root producer may invoke this ONLY directly
// after its own exact positive outer COMMIT and typed material checks. No parsed
// profile, caller flag or hydrated DTO can construct that producer state. No
// production caller for this lower phase exists yet.
func (p *installerPublisher) profile(profile *operatorprotocol.Profile) error {
	if p == nil {
		return errInstallerPublish
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.keyReady || p.profileReady || p.failed || p.closed {
		return errInstallerPublish
	}
	b, err := profile.Marshal()
	if err != nil {
		return p.rejectLocked()
	}
	defer clear(b)
	return p.runLocked(func(ctx context.Context) error {
		if err := p.files.create(ctx, installerProfile, b); err != nil {
			return err
		}
		p.profileReady = true
		return nil
	})
}

func (p *installerPublisher) runLocked(run func(context.Context) error) error {
	if !helperLive(p.ctx) || p.guard == nil {
		return p.rejectLocked()
	}
	work, cancel := context.WithTimeout(p.ctx, installerIdentityBudget)
	defer cancel()
	if !helperLive(work) || p.guard() != nil || !helperLive(work) || run(work) != nil || !helperLive(work) || p.guard() != nil || !helperLive(work) {
		return p.rejectLocked()
	}
	return nil
}

func (p *installerPublisher) rejectLocked() error { p.failed = true; return errInstallerPublish }

// Called by the enclosing owner's guard, without reentering that guard.
func (p *installerPublisher) revalidate() error {
	if p == nil {
		return errInstallerPublish
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started || p.failed || p.closed || !helperLive(p.ctx) || p.files == nil {
		return errInstallerPublish
	}
	work, cancel := context.WithTimeout(p.ctx, installerIdentityBudget)
	defer cancel()
	if p.files.revalidate(work) != nil || !helperLive(work) {
		return p.rejectLocked()
	}
	return nil
}
func (p *installerPublisher) close() error {
	if p == nil {
		return errInstallerPublish
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	p.keyReady = false
	p.profileReady = false
	if p.files != nil && p.files.close() != nil {
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return p.closeErr
	}
	p.files = nil
	p.guard = nil
	p.ctx = nil
	return nil
}

// Parse/canonical comparison is a byte-shape check, never real key custody.
func installerCanonicalArtifact(kind installerArtifact, b []byte) bool {
	if kind == installerKey {
		ring, e := secretformat.ParseKeyRing(b)
		if e != nil {
			return false
		}
		canonical, e := ring.Encode()
		if e != nil {
			return false
		}
		defer clear(canonical)
		return bytes.Equal(b, canonical)
	}
	if kind == installerProfile {
		profile, e := operatorprotocol.ParseProfile(b)
		if e != nil {
			return false
		}
		canonical, e := profile.Marshal()
		if e != nil {
			return false
		}
		defer clear(canonical)
		return bytes.Equal(b, canonical)
	}
	return false
}

// Validate selected lexical bindings before any native parent acquisition.
func installerPublishValues(config *durableconfig.Config, uid, gid uint32) (durableconfig.Values, error) {
	v, e := config.Values()
	if e != nil || uid == 0 || gid == 0 || uid != v.Owners.WriterUID {
		return durableconfig.Values{}, errInstallerPublish
	}
	return v, nil
}

// Fixed bounded file algorithm shared by native operations and pure fault
// tests. These private operations never return an admission/COMMIT token.
type installerWriteAttempt interface {
	establish(context.Context) error
	write(context.Context, []byte) error
	syncFile(context.Context) error
	closeWriter(context.Context) error
	syncParent(context.Context) error
	retain(context.Context, []byte) error
}

func installerWriteAll(ctx context.Context, a installerWriteAttempt, b []byte) error {
	if a == nil || len(b) < 1 || len(b) > secretformat.MaxKeyRingBytes {
		return errInstallerPublish
	}
	steps := []func() error{
		func() error { return a.establish(ctx) }, func() error { return a.write(ctx, b) }, func() error { return a.syncFile(ctx) },
		func() error { return a.closeWriter(ctx) }, func() error { return a.syncParent(ctx) }, func() error { return a.retain(ctx, b) },
	}
	for _, step := range steps {
		if !helperLive(ctx) {
			return errInstallerPublish
		}
		if err := step(); err != nil {
			return err
		}
		if !helperLive(ctx) {
			return errInstallerPublish
		}
	}
	return nil
}
