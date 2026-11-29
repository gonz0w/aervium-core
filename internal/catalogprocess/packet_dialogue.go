// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

// Private transport composition. Detached bindings/identities and guards are
// scheduling seams, NOT installed source/kernel/parent/target authority. Native
// callers must independently establish all of those before constructing either
// side. There is no installed caller or exported credential/launch override.
type packetDialogue struct{ state *packetDialogueState }
type packetDialogueState struct {
	bounds                        []packetBoundWatch
	deadline                      time.Time
	mu, opMu, runMu               sync.Mutex
	ctx                           context.Context
	cancel                        context.CancelFunc
	endpoint                      *packetEndpoint
	machine                       *bridgeMachine
	local                         bridgeDirection
	guard                         func(context.Context, string) error
	worker                        *client
	failed                        bool
	initialAccepted, ownerStarted bool
	finished                      bool
	stop                          func() bool
	wallDone                      chan struct{}
	finishOnce                    sync.Once
	finishErr                     error
}

var dialogueRoots = struct {
	sync.Mutex
	held map[*packetDialogueState]struct{}
}{held: make(map[*packetDialogueState]struct{})}

func (*packetDialogue) String() string     { return "[packet dialogue redacted]" }
func (p *packetDialogue) GoString() string { return p.String() }

func newPacketDialogue(ctx context.Context, endpoint *packetEndpoint, local bridgeDirection, binding bridgeBinding, ids [2]bridgeIdentity, guard func(context.Context, string) error) (*packetDialogue, error) {
	return makePacketDialogue(ctx, endpoint, local, binding, ids, guard, nil)
}

// Only the private first-admission bootstrap supplies first. The endpoint has
// already authenticated and charged exactly that record; never reset/replay its
// accounting or read a second admit before starting the worker.
func makePacketDialogue(ctx context.Context, endpoint *packetEndpoint, local bridgeDirection, binding bridgeBinding, ids [2]bridgeIdentity, guard func(context.Context, string) error, first []byte) (*packetDialogue, error) {
	return makeProfileDialogue(ctx, endpoint, local, binding, ids, guard, first, false)
}
func makeProfileDialogue(ctx context.Context, endpoint *packetEndpoint, local bridgeDirection, binding bridgeBinding, ids [2]bridgeIdentity, guard func(context.Context, string) error, first []byte, full bool) (*packetDialogue, error) {
	if endpoint == nil || guard == nil || local > bridgeOwner {
		return nil, errClient
	}
	m, e := newProfileBridge(ctx, binding, ids, full)
	if e != nil {
		return nil, e
	}
	endpoint.mu.Lock()
	wantCounts, wantBytes := [2]int{}, [2]int{}
	if first != nil {
		if local != bridgeOwner {
			endpoint.mu.Unlock()
			return nil, errClient
		}
		wantCounts[0], wantBytes[0] = 1, len(first)
	}
	valid := endpoint.full == full && endpoint.identity.same(ids[1-local]) && endpoint.liveLocked() && !endpoint.readEOF && !endpoint.writeEOF && endpoint.counts == wantCounts && endpoint.bytes == wantBytes && !m.deadline.After(endpoint.deadline)
	endpoint.mu.Unlock()
	if !valid {
		return nil, errClient
	}
	if first != nil && m.accept(bridgeRoot, first, ids[0]) != nil {
		return nil, errClient
	}
	work, cancel := context.WithCancel(ctx)
	m.ctx = work
	s := &packetDialogueState{ctx: work, cancel: cancel, endpoint: endpoint, machine: m, local: local, guard: guard, wallDone: make(chan struct{}), deadline: m.deadline, initialAccepted: first != nil}
	dialogueRoots.Lock()
	if len(dialogueRoots.held) >= 2 {
		dialogueRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	dialogueRoots.held[s] = struct{}{}
	dialogueRoots.Unlock()
	s.stop = context.AfterFunc(work, func() { defer close(s.wallDone); s.fail() })
	return &packetDialogue{state: s}, nil
}
func (s *packetDialogueState) fail() {
	s.mu.Lock()
	s.failed = true
	w := s.worker
	s.mu.Unlock()
	s.machine.fail()
	s.cancel()
	if w != nil {
		w.fail()
	}
	s.endpoint.fail(false)
	s.endpoint.closeRaw()
}
func (s *packetDialogueState) check(ctx context.Context, stage string) bool {
	s.mu.Lock()
	failed := s.failed
	s.mu.Unlock()
	if failed || !liveContext(ctx) || !s.machine.live() || s.guard(ctx, stage) != nil || !liveContext(ctx) || !s.machine.live() {
		s.fail()
		return false
	}
	return true
}
func (p *packetDialogue) effective(ctx context.Context) (context.Context, context.CancelFunc, error) {
	s := p.state
	work, cancel, e := s.machine.effective(ctx)
	if e != nil {
		return nil, nil, e
	}
	d, _ := work.Deadline()
	s.mu.Lock()
	if d.Before(s.deadline) {
		if len(s.bounds) >= s.endpoint.boundCap() {
			s.mu.Unlock()
			cancel()
			s.fail()
			return nil, nil, errClient
		}
		s.deadline = d
		retained, stop := context.WithDeadline(s.ctx, d)
		done := make(chan struct{})
		watch := context.AfterFunc(retained, func() { defer close(done); s.fail() })
		s.bounds = append(s.bounds, packetBoundWatch{watch, done, stop})
	}
	s.mu.Unlock()
	return work, cancel, nil
}
func (p *packetDialogue) send(ctx context.Context, kind string, extra map[string]any) error {
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return errClient
	}
	defer s.opMu.Unlock()
	work, cancel, e := p.effective(ctx)
	if e != nil {
		s.fail()
		return errClient
	}
	defer cancel()
	if !s.check(work, "before-send") {
		return errClient
	}
	m := s.machine
	m.mu.Lock()
	v := map[string]any{"kind": kind, "seq": int64(m.counts[s.local]), "fixture_id": m.binding.fixture, "attempt_id": m.binding.attempt, "peer": m.binding.peer}
	id := m.identities[s.local]
	m.mu.Unlock()
	for k, value := range extra {
		if _, exists := v[k]; exists {
			s.fail()
			return errClient
		}
		v[k] = value
	}
	if s.machine.full && kind == "admit" {
		v["profile"] = int64(2)
	}
	b, e := catalogbytes.Encode(v, bridgeLimits)
	// Validate the local transition before sending; failed transport cannot roll
	// back phase or consumed packet slots. Each side has its OWN state machine.
	if e != nil || m.accept(s.local, b, id) != nil || s.endpoint.send(work, b) != nil || !s.check(work, "after-send") {
		s.fail()
		return errClient
	}
	return nil
}
func (p *packetDialogue) receive(ctx context.Context) error {
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return errClient
	}
	defer s.opMu.Unlock()
	work, cancel, e := p.effective(ctx)
	if e != nil {
		s.fail()
		return errClient
	}
	defer cancel()
	if !s.check(work, "before-receive") {
		return errClient
	}
	b, e := s.endpoint.receive(work)
	if e != nil || s.machine.accept(1-s.local, b, s.endpoint.identity) != nil || !s.check(work, "after-receive") {
		s.fail()
		return errClient
	}
	return nil
}
func (p *packetDialogue) half(ctx context.Context, sending bool) error {
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return errClient
	}
	defer s.opMu.Unlock()
	work, cancel, e := p.effective(ctx)
	if e != nil {
		s.fail()
		return errClient
	}
	defer cancel()
	if !s.check(work, "before-half") {
		return errClient
	}
	dir := s.local
	if sending {
		e = s.endpoint.shutdown(work)
	} else {
		dir = 1 - dir
		_, e = s.endpoint.receive(work)
		if e == io.EOF {
			e = nil
		} else if e == nil {
			e = errClient
		}
	}
	if e != nil || s.machine.closeHalf(dir) != nil || !s.check(work, "after-half") {
		s.fail()
		return errClient
	}
	return nil
}
func (p *packetDialogue) finish() error {
	s := p.state
	s.finishOnce.Do(func() {
		s.opMu.Lock()
		defer s.opMu.Unlock() // join actual pending guards/operations
		if s.stop() {
			close(s.wallDone)
		}
		<-s.wallDone
		s.mu.Lock()
		bounds := append([]packetBoundWatch(nil), s.bounds...)
		s.mu.Unlock()
		for _, w := range bounds {
			if w.stop() {
				close(w.done)
			}
			<-w.done
			w.cancel()
		}
		ok := s.machine.complete()
		if s.endpoint.close() != nil {
			ok = false
		}
		if !ok || !s.check(s.ctx, "final-dialogue") {
			s.fail()
			s.finishErr = errCleanup
			return
		}
		s.mu.Lock()
		s.finished = true
		s.mu.Unlock()
		s.cancel()
		dialogueRoots.Lock()
		delete(dialogueRoots.held, s)
		dialogueRoots.Unlock()
	})
	s.mu.Lock()
	failed := s.failed
	s.mu.Unlock()
	if failed {
		return errCleanup
	}
	return s.finishErr
}

// Root sequencing only; observer must independently reserve its opening and
// perform real output/Wait/bridge/driver/source/OS absence joins. A callback's nil
// is scheduling evidence, never native acceptance or helper-stdio completion.
func (p *packetDialogue) runRoot(observe func(context.Context, int64) error) error {
	s := p.state
	if !s.runMu.TryLock() {
		s.fail()
		return errClient
	}
	defer s.runMu.Unlock()
	if s.local != bridgeRoot || observe == nil {
		s.fail()
		return errClient
	}
	work, cancel, e := p.effective(s.ctx)
	if e != nil {
		s.fail()
		return errClient
	}
	defer cancel()
	d, _ := work.Deadline()
	if p.send(work, "admit", map[string]any{"target_sha256": s.machine.binding.target, "deadline_unix_ns": d.UnixNano()}) != nil || p.receive(work) != nil {
		return errClient
	}
	for i := 0; i < s.machine.commandCap(); i++ {
		label := s.machine.commandLabelAt(i)
		if p.receive(work) != nil {
			return errClient
		}
		grant, stop, e := p.effective(work)
		if e != nil {
			s.fail()
			return errClient
		}
		d, _ = grant.Deadline()
		e = p.send(grant, "permitted", map[string]any{"command": label, "deadline_unix_ns": d.UnixNano()})
		stop()
		if e != nil {
			return errClient
		}
	}
	if p.receive(work) != nil || p.half(work, false) != nil {
		return errClient
	}
	proof, stop, e := p.effective(work)
	if e != nil {
		s.fail()
		return errClient
	}
	defer stop()
	s.machine.mu.Lock()
	pid := s.machine.pid
	s.machine.mu.Unlock()
	// Register callback custody with opMu before entry. Deadline failure marks
	// terminal independently; finish cannot invent a blocked callback's return.
	s.opMu.Lock()
	ok := s.check(proof, "before-observer") && observe(proof, pid) == nil && s.check(proof, "after-observer")
	s.opMu.Unlock()
	if !ok {
		p.terminate(proof, "observation")
		return errCleanup
	}
	if p.send(proof, "observed", map[string]any{"backend_pid": pid}) != nil || p.half(proof, true) != nil {
		return errCleanup
	}
	return p.finish()
}

// Best-effort terminal packet only while the trusted route/context still permit
// it. Reserve the eighth lifetime slot without undoing earlier phase/counts.
// All callbacks remain synchronously joined; no timeout fabricates a send return.
// Failure/expired/closed routes simply close, with no diagnostic fallback.
func (p *packetDialogue) terminate(ctx context.Context, code string) {
	s := p.state
	if code != "observation" && code != "query" && code != "cleanup" {
		s.fail()
		return
	}
	if !s.opMu.TryLock() {
		s.fail()
		return
	}
	defer s.opMu.Unlock()
	if s.check(ctx, "before-failed") {
		m := s.machine
		m.mu.Lock()
		v := map[string]any{"kind": "failed", "seq": int64(m.counts[s.local]), "fixture_id": m.binding.fixture, "attempt_id": m.binding.attempt, "peer": m.binding.peer, "code": code}
		id := m.identities[s.local]
		m.mu.Unlock()
		if b, e := catalogbytes.Encode(v, bridgeLimits); e == nil {
			_ = m.accept(s.local, b, id) // always terminal, even if malformed phase/budget
			_ = s.endpoint.send(ctx, b)
		}
	}
	s.fail()
}
