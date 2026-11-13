// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

// Private scheduling composition, not installed admission. The caller must
// independently retain actual parent/source/target/kernel/entry authority.
// Expected peer/target are never learned from the packet. Only fresh root-owned
// fixture/attempt IDs and the observer's held workload PID come from that first
// authenticated record. No installed executable or exported constructor exists.
type childBootstrap struct{ state *childBootstrapState }
type childBootstrapState struct {
	mu, opMu                           sync.Mutex
	ctx                                context.Context
	cancel                             context.CancelFunc
	admitCancel                        context.CancelFunc
	deadline                           time.Time
	bound                              packetBoundWatch
	endpoint                           *packetEndpoint
	peer, target, fixture              string
	full                               bool
	ids                                [2]bridgeIdentity
	guard                              func(context.Context, string) error
	wire                               *packetDialogue
	owner                              *packetOwner
	started, failed, closing, observed bool
	stop                               func() bool
	wallDone                           chan struct{}
	closeOnce                          sync.Once
	closeErr                           error
}

var childBootstrapRoots = struct {
	sync.Mutex
	held map[*childBootstrapState]struct{}
}{held: make(map[*childBootstrapState]struct{})}

func (*childBootstrap) String() string     { return "[child bootstrap redacted]" }
func (p *childBootstrap) GoString() string { return p.String() }

func newChildBootstrap(ctx context.Context, endpoint *packetEndpoint, peer, target string, ids [2]bridgeIdentity, guard func(context.Context, string) error) (*childBootstrap, error) {
	return newChildBootstrapFixture(ctx, endpoint, peer, target, "", ids, guard)
}

// Native child composition compares the held target's fixture after the root
// packet authenticates it. The older component has no target file expectation.
func newChildBootstrapFixture(ctx context.Context, endpoint *packetEndpoint, peer, target, fixture string, ids [2]bridgeIdentity, guard func(context.Context, string) error) (*childBootstrap, error) {
	return newChildBootstrapProfile(ctx, endpoint, peer, target, fixture, ids, guard, false)
}
func newChildBootstrapProfile(ctx context.Context, endpoint *packetEndpoint, peer, target, fixture string, ids [2]bridgeIdentity, guard func(context.Context, string) error, full bool) (*childBootstrap, error) {
	if fixture != "" && !fixedHex(fixture, 32) {
		return nil, errClient
	}
	if !inheritedPacketContext(ctx) || endpoint == nil || guard == nil || (peer != "runtime" && peer != "migrator") || !fixedHex(target, 64) || !ids[0].valid() || !ids[1].valid() || ids[0].pid == ids[1].pid || ids[0].uid != 0 || ids[0].euid != 0 || ids[0].gid != 0 || ids[0].egid != 0 || !slices.Equal(ids[0].groups, []uint32{0}) || ids[1].uid == 0 {
		return nil, errClient
	}
	d, _ := ctx.Deadline()
	endpoint.mu.Lock()
	ok := endpoint.full == full && endpoint.liveLocked() && endpoint.identity.same(ids[0]) && endpoint.counts == [2]int{} && endpoint.bytes == [2]int{} && !endpoint.readEOF && !endpoint.writeEOF && !d.After(endpoint.deadline)
	endpoint.mu.Unlock()
	if !ok {
		return nil, errClient
	}
	for i := range ids {
		ids[i].groups = slices.Clone(ids[i].groups)
	}
	work, cancel := context.WithCancel(ctx)
	s := &childBootstrapState{ctx: work, cancel: cancel, endpoint: endpoint, peer: peer, target: target, fixture: fixture, full: full, ids: ids, guard: guard, wallDone: make(chan struct{}), deadline: d}
	childBootstrapRoots.Lock()
	childBootstrapRoots.held[s] = struct{}{}
	childBootstrapRoots.Unlock()
	s.stop = context.AfterFunc(work, func() { defer close(s.wallDone); s.fail() })
	return &childBootstrap{s}, nil
}
func (s *childBootstrapState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && !s.closing && liveContext(s.ctx) && time.Now().Before(s.deadline)
}
func (s *childBootstrapState) fail() {
	s.mu.Lock()
	s.failed = true
	w := s.wire
	s.mu.Unlock()
	s.cancel()
	if w != nil {
		w.state.fail()
	}
	s.endpoint.fail(false)
	s.endpoint.closeRaw()
}
func (s *childBootstrapState) check(ctx context.Context, stage string) bool {
	if !s.live() || !liveContext(ctx) || s.guard(ctx, stage) != nil || !s.live() || !liveContext(ctx) {
		s.fail()
		return false
	}
	return true
}
func (s *childBootstrapState) begin() bool {
	if !s.opMu.TryLock() {
		s.fail()
		return false
	}
	s.mu.Lock()
	ok := !s.started
	s.started = true
	s.mu.Unlock()
	if !ok || !s.check(s.ctx, "before-first-admit") {
		s.opMu.Unlock()
		s.fail()
		return false
	}
	return true // caller owns opMu across receive, factory and post-guards
}
func (s *childBootstrapState) first(observer bool) ([]byte, bridgeBinding, context.Context, context.CancelFunc, int64, error) {
	reject := func() ([]byte, bridgeBinding, context.Context, context.CancelFunc, int64, error) {
		s.fail()
		return nil, bridgeBinding{}, nil, nil, 0, errClient
	}
	data, e := s.endpoint.receive(s.ctx)
	if e != nil || !s.check(s.ctx, "after-first-admit") || catalogbytes.Validate(data, bridgeLimits) != nil {
		return reject()
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v map[string]any
	if d.Decode(&v) != nil {
		return reject()
	}
	keys := 7
	if s.full {
		keys++
	}
	if observer {
		keys++
	}
	b := bridgeBinding{installedText(v["fixture_id"]), installedText(v["attempt_id"]), s.peer, s.target}
	seq, ok := number(v, "seq")
	ns, bounded := number(v, "deadline_unix_ns")
	deadline, _ := s.ctx.Deadline()
	if s.fixture != "" && b.fixture != s.fixture {
		return reject()
	}
	profile := false
	if s.full {
		n, ok := number(v, "profile")
		profile = ok && n == 2
	} else {
		_, present := v["profile"]
		profile = !present
	}
	if !profile || len(v) != keys || !b.valid() || v["kind"] != "admit" || v["peer"] != s.peer || v["target_sha256"] != s.target || !ok || seq != 0 || !bounded || ns <= 0 || ns > deadline.UnixNano() {
		return reject()
	}
	pid := int64(0)
	if observer {
		var valid bool
		pid, valid = number(v, "backend_pid")
		if !valid || pid < 1 || pid > 2147483647 {
			return reject()
		}
	}
	tight := deadline.Add(time.Duration(ns - deadline.UnixNano()))
	if !time.Now().Before(tight) {
		return reject()
	}
	work, cancel := context.WithDeadline(s.ctx, tight)
	if s.endpoint.bound(work) != nil || !s.check(work, "bound-first-admit") {
		cancel()
		return reject()
	}
	// Keep the tighter attempt wall after endpoint/dialogue completion. The
	// operation context can be canceled on return, but final close is still
	// part of this original attempt and must not regain the wider parent wall.
	retained, stop := context.WithDeadline(s.ctx, tight)
	done := make(chan struct{})
	watch := context.AfterFunc(retained, func() { defer close(done); s.fail() })
	s.mu.Lock()
	s.deadline = tight
	s.bound = packetBoundWatch{watch, done, stop}
	s.mu.Unlock()
	return data, b, work, cancel, pid, nil
}

func (p *childBootstrap) owner(start func(context.Context) (*client, error)) (*packetOwner, error) {
	if p == nil || p.state == nil {
		return nil, errClient
	}
	s := p.state
	if !s.begin() {
		return nil, errClient
	}
	defer s.opMu.Unlock()
	if start == nil {
		s.fail()
		return nil, errClient
	}
	data, b, work, cancel, _, e := s.first(false)
	if e != nil {
		return nil, e
	}
	// The dialogue retains its own original/tightened watches. Do not cancel
	// this admitted parent context until the bootstrap's final close.
	s.admitCancel = cancel
	w, e := makeProfileDialogue(work, s.endpoint, bridgeOwner, b, s.ids, func(ctx context.Context, stage string) error {
		if !s.check(ctx, stage) {
			return errClient
		}
		return nil
	}, data, s.full)
	s.mu.Lock()
	s.wire = w
	s.mu.Unlock()
	if e != nil || !s.check(work, "before-owner-factory") {
		s.fail()
		return nil, errClient
	}
	s.owner, e = startPacketOwner(w, start)
	if e != nil || !s.check(work, "after-owner-factory") {
		s.fail()
		return s.owner, errClient
	}
	return s.owner, nil
}
func (p *childBootstrap) observe(run func(context.Context, int64) error) error {
	if p == nil || p.state == nil {
		return errClient
	}
	s := p.state
	if !s.begin() {
		return errClient
	}
	defer s.opMu.Unlock()
	if run == nil {
		s.fail()
		return errClient
	}
	_, _, work, cancel, pid, e := s.first(true)
	if e != nil {
		return e
	}
	defer cancel()
	if _, e = s.endpoint.receive(work); e != io.EOF || !s.check(work, "observer-admit-EOF") {
		s.fail()
		return errClient
	}
	if run(work, pid) != nil || !s.check(work, "after-observer-run") {
		s.fail()
		return errClient
	}
	if s.endpoint.close() != nil || !s.check(work, "after-observer-endpoint-close") {
		s.fail()
		return errClient
	}
	s.mu.Lock()
	s.observed = true
	s.mu.Unlock()
	return nil
}
func (p *childBootstrap) close() error {
	if p == nil || p.state == nil {
		return errClient
	}
	s := p.state
	s.closeOnce.Do(func() {
		s.mu.Lock()
		observed, w := s.observed, s.wire
		s.closing = true // no late factory or observation can revive this entry
		s.mu.Unlock()
		finished := false
		if w != nil {
			w.state.mu.Lock()
			finished = w.state.finished && !w.state.failed
			w.state.mu.Unlock()
		}
		if !observed && !finished {
			s.fail()
		} // wake pending operations before joining
		if s.stop() {
			close(s.wallDone)
		}
		<-s.wallDone
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if s.bound.stop != nil {
			if s.bound.stop() {
				close(s.bound.done)
			}
			<-s.bound.done
			s.bound.cancel()
		}
		ok := observed || finished
		if s.owner != nil && s.owner.Finish(s.ctx, 0, false) != nil {
			ok = false
		}
		if s.wire != nil && s.wire.finish() != nil {
			ok = false
		}
		if s.endpoint.close() != nil {
			ok = false
		}
		s.mu.Lock()
		ok = ok && !s.failed && liveContext(s.ctx) && time.Now().Before(s.deadline)
		s.mu.Unlock()
		if s.admitCancel != nil {
			s.admitCancel()
		}
		s.cancel()
		if !ok {
			s.closeErr = errCleanup
			return
		}
		childBootstrapRoots.Lock()
		delete(childBootstrapRoots.held, s)
		childBootstrapRoots.Unlock()
	})
	return s.closeErr
}
