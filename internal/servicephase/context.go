// SPDX-License-Identifier: BSD-3-Clause
// Package servicephase owns the scheduling bounds of one original service
// session. It supplies no identity, native admission, key or readiness authority.
package servicephase

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

var ErrPhase = errors.New("service lifetime phase rejected")

type Phase uint8

const (
	Startup Phase = iota + 1
	Idle
	Epoch
	Stopping
	Failed
)

type contextKey struct{}

// Context keeps its original identity across startup, joined operations and
// shutdown. An invalid transition or elapsed bound is terminal, never renewed.
type Context struct {
	mu             sync.Mutex
	parent         context.Context
	startup, bound time.Time
	phase          Phase
	id             uint64
	done           chan struct{}
	timer          *time.Timer
	stopParent     func() bool
}

func New(parent context.Context, startupDeadline time.Time) (*Context, error) {
	now := time.Now()
	if parent == nil || parent.Err() != nil || !now.Before(startupDeadline) || startupDeadline.After(now.Add(60*time.Second)) {
		return nil, ErrPhase
	}
	if d, ok := parent.Deadline(); ok && startupDeadline.After(d) {
		return nil, ErrPhase
	}
	s := &Context{parent: parent, startup: startupDeadline, bound: startupDeadline, phase: Startup, done: make(chan struct{})}
	s.mu.Lock()
	s.timer = time.AfterFunc(time.Until(startupDeadline), s.Fail)
	s.stopParent = context.AfterFunc(parent, s.Fail)
	s.mu.Unlock()
	return s, nil
}

func From(ctx context.Context) *Context {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(contextKey{}).(*Context)
	return s
}
func (s *Context) Value(key any) any {
	if key == (contextKey{}) {
		return s
	}
	return s.parent.Value(key)
}
func (s *Context) Done() <-chan struct{}      { return s.done }
func (s *Context) StartupDeadline() time.Time { return s.startup }

func (s *Context) validLocked() bool {
	if s.phase == Failed {
		return false
	}
	now := time.Now()
	parent, limited := s.parent.Deadline()
	if s.parent.Err() != nil || limited && !now.Before(parent) || !s.bound.IsZero() && !now.Before(s.bound) {
		s.failLocked()
		return false
	}
	return true
}
func (s *Context) Snapshot() (Phase, uint64, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok := s.validLocked()
	return s.phase, s.id, s.bound, ok
}
func (s *Context) Deadline() (time.Time, bool) {
	_, _, d, ok := s.Snapshot()
	return d, ok && !d.IsZero()
}
func (s *Context) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validLocked() {
		return context.Canceled
	}
	return nil
}

func (s *Context) failLocked() {
	if s.phase != Failed {
		s.phase = Failed
		if s.timer != nil {
			s.timer.Stop()
		}
		close(s.done)
	}
}
func (s *Context) Fail() { s.mu.Lock(); defer s.mu.Unlock(); s.failLocked() }
func (s *Context) stopBoundLocked() bool {
	if s.timer == nil || !s.timer.Stop() {
		s.failLocked()
		return false
	}
	s.timer = nil
	return true
}

func (s *Context) Promote() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validLocked() || s.phase != Startup || !s.stopBoundLocked() {
		s.failLocked()
		return ErrPhase
	}
	s.phase, s.bound = Idle, time.Time{}
	return nil
}
func (s *Context) beginBoundLocked(phase Phase, d time.Time) error {
	now := time.Now()
	if !s.validLocked() || s.phase != Idle || !now.Before(d) || d.After(now.Add(5*time.Second)) {
		s.failLocked()
		return ErrPhase
	}
	if parent, ok := s.parent.Deadline(); ok && d.After(parent) {
		s.failLocked()
		return ErrPhase
	}
	s.phase, s.bound = phase, d
	s.timer = time.AfterFunc(time.Until(d), s.Fail)
	return nil
}
func (s *Context) BeginEpoch(id uint64, d time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.id == math.MaxUint64 || id != s.id+1 {
		s.failLocked()
		return ErrPhase
	}
	if e := s.beginBoundLocked(Epoch, d); e != nil {
		return e
	}
	s.id = id
	return nil
}
func (s *Context) EndEpoch(id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validLocked() || s.phase != Epoch || s.id != id || !s.stopBoundLocked() {
		s.failLocked()
		return ErrPhase
	}
	s.phase, s.bound = Idle, time.Time{}
	return nil
}
func (s *Context) Shutdown(d time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.beginBoundLocked(Stopping, d)
}

// Finish ends this same lifetime only after the caller has independently joined
// its original worker/resources. It does not certify those joins or release them.
func (s *Context) Finish() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validLocked() || s.phase != Stopping || !s.stopBoundLocked() {
		s.failLocked()
		return ErrPhase
	}
	s.failLocked()
	if s.stopParent != nil {
		s.stopParent()
	}
	return nil
}

var _ context.Context = (*Context)(nil)
