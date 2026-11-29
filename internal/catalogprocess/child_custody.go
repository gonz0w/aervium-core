// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Scheduling seams only. The fixed native constructor provides kernel capture,
// fd3 adoption and native held sources internally; no exported override exists.
type childCustodyOps struct {
	capture func(context.Context) (childEntryObservation, error)
	packet  func(context.Context) (*inheritedPacket, error)
	sources func(context.Context) (*childSources, error)
}
type childCustody struct{ state *childCustodyState }
type childCustodyState struct {
	mu, opMu, guardMu sync.Mutex
	ctx, parent       context.Context
	cancel            context.CancelFunc
	bound             packetBoundWatch
	bounds            []packetBoundWatch
	deadline          time.Time
	stop              func() bool
	done              chan struct{}
	ops               childCustodyOps
	kind, peer        string
	full              bool
	initial           childEntryObservation
	packet            *inheritedPacket
	sources           *childSources
	bootstrap         *childBootstrap
	failed, closing   bool
	closeOnce         sync.Once
	closeErr          error
}

var childCustodyRoots = struct {
	sync.Mutex
	held map[*childCustodyState]struct{}
}{held: make(map[*childCustodyState]struct{})}

func (*childCustody) String() string     { return "[child custody redacted]" }
func (p *childCustody) GoString() string { return p.String() }
func newChildCustody(ctx context.Context, kind, peer string, ops childCustodyOps) (*childCustody, error) {
	return newChildCustodyProfile(ctx, kind, peer, ops, false)
}
func newChildCustodyProfile(ctx context.Context, kind, peer string, ops childCustodyOps, full bool) (*childCustody, error) {
	if !inheritedPacketContext(ctx) || childToolIndex(kind) < 0 || (peer != "runtime" && peer != "migrator") || ops.capture == nil || ops.packet == nil || ops.sources == nil {
		return nil, errInstalled
	}
	work, cancel := context.WithCancel(ctx)
	s := &childCustodyState{ctx: work, parent: ctx, cancel: cancel, kind: kind, peer: peer, ops: ops, full: full, done: make(chan struct{})}
	p := &childCustody{s}
	childCustodyRoots.Lock()
	if len(childCustodyRoots.held) != 0 {
		childCustodyRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	childCustodyRoots.held[s] = struct{}{}
	childCustodyRoots.Unlock()
	s.stop = context.AfterFunc(work, func() { defer close(s.done); s.fail() })
	s.opMu.Lock()
	e := s.acquire()
	s.opMu.Unlock()
	if e != nil {
		s.fail()
		_ = p.close()
		return p, errInstalled
	}
	return p, nil
}
func (s *childCustodyState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && !s.closing && liveContext(s.ctx)
}
func (s *childCustodyState) fail() {
	s.mu.Lock()
	s.failed = true
	p, b := s.packet, s.bootstrap
	s.mu.Unlock()
	s.cancel()
	if p != nil {
		p.state.fail()
	}
	if b != nil {
		b.state.fail()
	}
}
func (s *childCustodyState) acquire() error {
	v, e := s.ops.capture(s.ctx)
	if e != nil || !s.live() {
		return errInstalled
	}
	tight, ok := v.entryProfile(s.ctx, s.kind, s.peer, s.full)
	if !ok {
		return errInstalled
	}
	v.credentials.Groups = slices.Clone(v.credentials.Groups)
	s.initial = v
	work, cancel := context.WithDeadline(s.ctx, tight)
	done := make(chan struct{})
	watch := context.AfterFunc(work, func() { defer close(done); s.fail() })
	s.mu.Lock()
	s.deadline = tight
	s.ctx = work
	s.bound = packetBoundWatch{watch, done, cancel}
	s.mu.Unlock()
	p, e := s.ops.packet(work)
	s.mu.Lock()
	s.packet = p
	s.mu.Unlock()
	if e != nil || p == nil || !s.live() {
		return errInstalled
	}
	sources, e := s.ops.sources(work)
	s.mu.Lock()
	s.sources = sources
	s.mu.Unlock()
	if e != nil || sources == nil || !s.live() || !s.initial.peer(sources.state.seed, s.kind, s.peer) || s.guard(work, "before-child-bind") != nil {
		return errInstalled
	}
	ids, e := s.initial.identities()
	if e != nil {
		return errInstalled
	}
	ep, e := p.bindProfile(ids[0], s.full)
	if e != nil || ep == nil {
		return errInstalled
	}
	target := sources.state.target
	b, e := newChildBootstrapProfile(work, ep, s.peer, target.digest, target.fixture, ids, s.guard, s.full)
	s.mu.Lock()
	s.bootstrap = b
	s.mu.Unlock()
	if e != nil || b == nil || s.guard(work, "after-child-bind") != nil {
		return errInstalled
	}
	return nil
}
func (s *childCustodyState) validate(ctx context.Context, stage string) bool {
	if !liveContext(ctx) || s.sources == nil || s.packet == nil {
		return false
	}
	v, e := s.ops.capture(ctx)
	if e != nil || !v.same(s.initial) {
		return false
	}
	if _, ok := v.entryProfile(s.parent, s.kind, s.peer, s.full); !ok || !v.peer(s.sources.state.seed, s.kind, s.peer) {
		return false
	}
	if s.sources.guard() != nil || s.packet.guard(stage) != nil {
		return false
	}
	v, e = s.ops.capture(ctx)
	return e == nil && v.same(s.initial) && liveContext(ctx)
}

// Retain every earlier operation wall beyond this guard's return. A separate
// active caller watch propagates cancellation while kernel/source callbacks are
// pending; stopping either watch never fabricates callback/descriptor joins.
func (s *childCustodyState) tighten(ctx context.Context) bool {
	if !liveContext(ctx) {
		return false
	}
	d, _ := ctx.Deadline()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !d.Before(s.deadline) {
		return true
	}
	limit := 18
	if s.full {
		limit = 82
	}
	if len(s.bounds) >= limit {
		return false
	}
	retained, cancel := context.WithDeadline(s.ctx, d)
	done := make(chan struct{})
	stop := context.AfterFunc(retained, func() { defer close(done); s.fail() })
	s.bounds = append(s.bounds, packetBoundWatch{stop, done, cancel})
	s.deadline = d
	return true
}
func (s *childCustodyState) guard(ctx context.Context, stage string) (err error) {
	if !s.guardMu.TryLock() {
		s.fail()
		return errInstalled
	}
	defer s.guardMu.Unlock()
	if ctx == nil {
		s.fail()
		return errInstalled
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); s.fail() })
	defer func() {
		if stop() {
			close(done)
		}
		<-done
		if !s.live() || !liveContext(ctx) {
			s.fail()
			err = errInstalled
		}
	}()
	if !s.live() || !s.tighten(ctx) || !s.validate(ctx, stage) || !s.live() {
		s.fail()
		return errInstalled
	}
	return nil
}
func (p *childCustody) owner(start func(context.Context) (*client, error)) (*packetOwner, error) {
	if p == nil || p.state == nil {
		return nil, errInstalled
	}
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return nil, errInstalled
	}
	defer s.opMu.Unlock()
	if s.kind != "owner" || !s.live() || s.bootstrap == nil {
		s.fail()
		return nil, errInstalled
	}
	return s.bootstrap.owner(start)
}
func (p *childCustody) observe(run func(context.Context, int64) error) error {
	if p == nil || p.state == nil {
		return errInstalled
	}
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return errInstalled
	}
	defer s.opMu.Unlock()
	if s.kind != "observer" || !s.live() || s.bootstrap == nil {
		s.fail()
		return errInstalled
	}
	return s.bootstrap.observe(run)
}
func (s *childCustodyState) completed() bool {
	s.mu.Lock()
	b := s.bootstrap
	s.mu.Unlock()
	if b == nil {
		return false
	}
	b.state.mu.Lock()
	observed, w := b.state.observed, b.state.wire
	b.state.mu.Unlock()
	if observed {
		return true
	}
	if w == nil {
		return false
	}
	w.state.mu.Lock()
	defer w.state.mu.Unlock()
	return w.state.finished && !w.state.failed
}
func (p *childCustody) close() error {
	if p == nil || p.state == nil {
		return errCleanup
	}
	s := p.state
	s.closeOnce.Do(func() {
		complete := s.completed()
		s.mu.Lock()
		s.closing = true
		s.mu.Unlock()
		if !complete {
			s.fail()
		}
		s.opMu.Lock()
		defer s.opMu.Unlock()
		ok := complete
		if s.bootstrap != nil && s.bootstrap.close() != nil {
			ok = false
		}
		s.guardMu.Lock()
		if ok && !s.validate(s.ctx, "final-dialogue") {
			ok = false
		}
		if s.packet != nil && s.packet.close() != nil {
			ok = false
		}
		if s.sources != nil && s.sources.close() != nil {
			ok = false
		}
		s.guardMu.Unlock()
		if s.stop() {
			close(s.done)
		}
		<-s.done
		if s.bound.stop != nil {
			if s.bound.stop() {
				close(s.bound.done)
			}
			<-s.bound.done
		}
		for _, w := range s.bounds {
			if w.stop() {
				close(w.done)
			}
			<-w.done
			w.cancel()
		}
		deadline := s.deadline
		if s.packet != nil && s.packet.state.endpoint != nil {
			ep := s.packet.state.endpoint
			ep.mu.Lock()
			if ep.deadline.Before(deadline) {
				deadline = ep.deadline
			}
			ep.mu.Unlock()
		}
		s.mu.Lock()
		ok = ok && !s.failed && liveContext(s.parent) && time.Now().Before(deadline)
		s.mu.Unlock()
		if s.bound.cancel != nil {
			s.bound.cancel()
		}
		s.cancel()
		if !ok {
			s.closeErr = errCleanup
			return
		}
		childCustodyRoots.Lock()
		delete(childCustodyRoots.held, s)
		childCustodyRoots.Unlock()
	})
	return s.closeErr
}
