// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"sync"
)

var (
	errIdentityLifetime         = errors.New("identity lifetime rejected")
	errIdentityLifetimeShutdown = errors.New("identity lifetime cleanup unconfirmed; process shutdown required")
)

type identityLifetimePhase uint8

const (
	identityConstructing identityLifetimePhase = iota
	identityLive
	identityInvalidating
	identityClosed
	identityShutdown
)

// This private scheduling component establishes no native identity, selected
// name or action authority. The future fixed native constructor must bind its
// own sources/credentials/executor and retain terminal resources until shutdown.
// Copies share one state. No caller outside custody can supply a releaser.
type identityLifetime struct{ state *identityLifetimeState }

type identityLifetimeState struct {
	mu        sync.Mutex
	operation sync.Mutex
	phase     identityLifetimePhase
	ctx       context.Context
	cancel    context.CancelFunc
	release   func() error
	closeErr  error
	cleanup   sync.Once
	done      chan struct{}
	stopHook  func() bool
	hookDone  chan struct{}
}

func (identityLifetime) String() string     { return "[identity lifetime redacted]" }
func (l identityLifetime) GoString() string { return l.String() }

// Create scheduling state BEFORE acquiring native resources. The private
// releaser will close only resources acquired under a successful begin/finish
// pair; it must not call back into this lifetime. This is not owner admission.
func newIdentityLifetime(ctx context.Context, release func() error) (*identityLifetime, error) {
	if ctx == nil || ctx.Err() != nil || release == nil {
		return nil, errIdentityLifetime
	}
	work, cancel := context.WithCancel(ctx)
	s := &identityLifetimeState{ctx: work, cancel: cancel, release: release, done: make(chan struct{}), hookDone: make(chan struct{})}
	// Publish the stop function before the hook can inspect state. The hook is
	// attached to the original caller context, not the executor's work deadline.
	s.mu.Lock()
	s.stopHook = context.AfterFunc(ctx, func() {
		defer close(s.hookDone)
		s.invalidate()
		s.cleanUp()
	})
	s.mu.Unlock()
	return &identityLifetime{state: s}, nil
}

// begin holds the operation lock until finish. Overlap rejects without
// invalidating the active operation. No token or reusable validity is returned.
func (l *identityLifetime) begin() (context.Context, error) {
	if l == nil || l.state == nil || !l.state.operation.TryLock() {
		return nil, errIdentityLifetime
	}
	s := l.state
	s.mu.Lock()
	active := (s.phase == identityConstructing || s.phase == identityLive) && s.ctx.Err() == nil
	s.mu.Unlock()
	if !active {
		s.operation.Unlock()
		if s.close() == errIdentityLifetimeShutdown {
			return nil, errIdentityLifetimeShutdown
		}
		return nil, errIdentityLifetime
	}
	return s.ctx, nil
}

// finish is paired only with a successful begin. Its final state/context check
// is the completion linearization point; close/cancel that precedes it rejects.
// The native constructor must separately prove every admission barrier/result.
func (l *identityLifetime) finish(failure error) error {
	s := l.state
	s.mu.Lock()
	if errors.Is(failure, errIdentityLifetimeShutdown) || errors.Is(failure, errHelperShutdown) {
		// Cleanup uncertainty wins over an ordinary concurrent cancellation.
		s.phase, s.closeErr = identityShutdown, errIdentityLifetimeShutdown
	} else if failure != nil || s.ctx.Err() != nil {
		if s.phase == identityConstructing || s.phase == identityLive {
			s.phase = identityInvalidating
		}
	} else if s.phase == identityConstructing {
		s.phase = identityLive
	}
	accepted := failure == nil && s.phase == identityLive && s.ctx.Err() == nil
	s.mu.Unlock()
	if !accepted {
		s.cancel()
	}
	s.operation.Unlock()
	if !accepted {
		if s.close() == errIdentityLifetimeShutdown {
			return errIdentityLifetimeShutdown
		}
		return errIdentityLifetime
	}
	return nil
}

func (s *identityLifetimeState) invalidate() {
	s.mu.Lock()
	if s.phase == identityConstructing || s.phase == identityLive {
		s.phase = identityInvalidating
	}
	s.mu.Unlock()
	// Cancel BEFORE waiting on operation/cleanup. Never hold the state mutex
	// across a child wait or invoke a releaser while holding that mutex.
	s.cancel()
}

func (s *identityLifetimeState) cleanUp() {
	s.cleanup.Do(func() {
		s.operation.Lock()
		s.mu.Lock()
		shutdown, release := s.phase == identityShutdown, s.release
		s.mu.Unlock()
		var outcome error
		if shutdown || release() != nil {
			// A pending/uncertain child must keep the resources held. Short
			// circuit prevents any release, even if that child exits later.
			outcome = errIdentityLifetimeShutdown
		}
		if outcome != nil {
			retainIdentityShutdown(s)
		}
		s.mu.Lock()
		s.closeErr = outcome
		if outcome != nil {
			s.phase = identityShutdown
		} else {
			s.phase, s.release = identityClosed, nil
		}
		s.mu.Unlock()
		s.operation.Unlock()
		close(s.done)
	})
}

func (s *identityLifetimeState) close() error {
	s.invalidate()
	if s.stopHook() {
		// The hook will never run; the successful stopper owns completion.
		close(s.hookDone)
	}
	s.cleanUp()
	// Stop alone does not wait for an already-running AfterFunc. Synchronize
	// its completion without holding either mutex or owning a second cleanup.
	<-s.hookDone
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeErr
}

func (l *identityLifetime) close() error {
	if l == nil || l.state == nil {
		return errIdentityLifetime
	}
	return l.state.close()
}
