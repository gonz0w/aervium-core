// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// Explicit HOST composition only. Factories/guards/target/absence metadata are
// scheduling seams, never native source/kernel/PG/socket/parent/entry authority.
// No installed/exported constructor, CLI or same-VM host handoff exists here.
type controllerOps struct {
	synthetic   bool
	sources     func(context.Context) (*installedSources, error)
	server      func(context.Context, *installedSources) (*rootProcess, error)
	target      func(context.Context, *installedSources, *rootProcess, string) ([]byte, installedTarget, error)
	targetGuard func(context.Context, string) error
	targetClose func() error
	helper      func(context.Context, *installedSources, string, string) (*rootProcess, error)
	root        func() bridgeIdentity
	absence     func(int64) syscall.Errno
}
type fixtureController struct{ state *controllerState }
type controllerState struct {
	mu                                                      sync.Mutex
	ctx                                                     context.Context
	cancel                                                  context.CancelFunc
	ops                                                     controllerOps
	id                                                      string
	sources                                                 *installedSources
	server                                                  *rootProcess
	target                                                  installedTarget
	helpers                                                 []*rootProcess
	wires                                                   []*packetDialogue
	results                                                 [2]catalogroles.Result
	started, failed, targetAttempted, active, observerTaken bool
	next, openings                                          int
	full                                                    bool
	admissionFixture                                        string
	done, wallDone, terminal                                chan struct{}
	terminalOnce, finishOnce                                sync.Once
	stopWall                                                func() bool
	finishErr                                               error
}

var controllerRoots = struct {
	sync.Mutex
	held map[*controllerState]struct{}
}{held: make(map[*controllerState]struct{})}

func (*fixtureController) String() string     { return "[fixture controller redacted]" }
func (p *fixtureController) GoString() string { return p.String() }
func newHostController(ctx context.Context, ops controllerOps) (*fixtureController, error) {
	return newHostControllerProfile(ctx, ops, false)
}
func newHostFullController(ctx context.Context, ops controllerOps) (*fixtureController, error) {
	return newHostControllerProfile(ctx, ops, true)
}
func newHostControllerProfile(ctx context.Context, ops controllerOps, full bool) (*fixtureController, error) {
	if !ops.synthetic {
		return nil, errClient
	}
	return newControllerProfile(ctx, ops, full)
}
func newControllerProfile(ctx context.Context, ops controllerOps, full bool) (*fixtureController, error) {
	if !liveContext(ctx) || ops.sources == nil || ops.server == nil || ops.target == nil || ops.targetGuard == nil || ops.targetClose == nil || ops.helper == nil || ops.root == nil || ops.absence == nil {
		return nil, errClient
	}
	d, _ := ctx.Deadline()
	if time.Until(d) > 30*time.Second {
		return nil, errClient
	}
	work, cancel := context.WithCancel(ctx)
	s := &controllerState{ctx: work, cancel: cancel, ops: ops, full: full, done: make(chan struct{}), wallDone: make(chan struct{}), terminal: make(chan struct{})}
	controllerRoots.Lock()
	if len(controllerRoots.held) != 0 {
		controllerRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	controllerRoots.held[s] = struct{}{}
	controllerRoots.Unlock()
	s.stopWall = context.AfterFunc(work, func() { defer close(s.wallDone); s.fail() })
	return &fixtureController{s}, nil
}
func (s *controllerState) fail() {
	s.mu.Lock()
	s.failed = true
	s.mu.Unlock()
	s.terminalOnce.Do(func() { close(s.terminal) })
	s.cancel()
}
func (s *controllerState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && liveContext(s.ctx)
}
func (s *controllerState) guard(ctx context.Context, stage string) bool {
	if !s.live() || !liveContext(ctx) || s.sources == nil || s.sources.guard() != nil || s.ops.targetGuard(ctx, stage) != nil || !s.live() || !liveContext(ctx) {
		s.fail()
		return false
	}
	if s.server != nil {
		s.server.state.mu.Lock()
		ok := s.server.state.process != nil && !s.server.state.waitReturned && !s.server.state.failed
		s.server.state.mu.Unlock()
		if !ok {
			s.fail()
			return false
		}
	}
	return true
}
func (s *controllerState) recordHelper(p *rootProcess) {
	s.mu.Lock()
	if p != nil {
		s.helpers = append(s.helpers, p)
	}
	s.mu.Unlock()
}
func (p *fixtureController) run() ([2]catalogroles.Result, error) {
	s := p.state
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		s.fail()
		return [2]catalogroles.Result{}, errClient
	}
	s.started = true
	s.mu.Unlock()
	e := func() error {
		defer close(s.done)
		var e error
		if s.admissionFixture != "" {
			if !fixedHex(s.admissionFixture, 32) {
				return errClient
			}
			s.id = s.admissionFixture
		} else {
			s.id, e = freshID()
			if e != nil {
				return e
			}
		}
		s.sources, e = s.ops.sources(s.ctx)
		if e != nil || s.sources == nil || s.sources.state.full != s.full || !s.guard(s.ctx, "sources") {
			return errCleanup
		}
		s.server, e = s.ops.server(s.ctx, s.sources)
		if e != nil || s.server == nil || s.server.state.kind != "server" || s.server.started() != nil || !s.guard(s.ctx, "server") {
			return errCleanup
		}
		s.targetAttempted = true
		wire, target, e := s.ops.target(s.ctx, s.sources, s.server, s.id)
		s.target = target
		s.server.state.mu.Lock()
		process := s.server.state.process
		s.server.state.mu.Unlock()
		if e != nil || process == nil || target.server.pid != int64(process.Pid) || target.fixture != s.id || !s.guard(s.ctx, "before-seal") || s.sources.seal(wire, target) != nil || !s.guard(s.ctx, "after-seal") {
			return errCleanup
		}
		for _, peer := range []string{"runtime", "migrator"} {
			if p.peer(peer) != nil {
				return errCleanup
			}
		}
		return nil
	}()
	if e != nil {
		s.fail()
	}
	return p.finish()
}
func controllerPeerIdentity(p *rootProcess, sources *installedSources, peer string) bridgeIdentity {
	index := 1
	if peer == "migrator" {
		index = 2
	}
	a := sources.state.seed.identities[index]
	p.state.mu.Lock()
	process := p.state.process
	p.state.mu.Unlock()
	if process == nil || process.Pid < 1 || process.Pid > 2147483647 || a.count < 1 || a.count > 3 {
		return bridgeIdentity{}
	}
	uid, ok := installedPositiveID(a.uid)
	gid, valid := installedPositiveID(a.gid)
	if !ok || !valid {
		return bridgeIdentity{}
	}
	id := bridgeIdentity{pid: uint32(process.Pid), uid: uid, euid: uid, gid: gid, egid: gid}
	for _, g := range a.groups[:a.count] {
		if g < 0 || g > 2147483647 {
			return bridgeIdentity{}
		}
		id.groups = append(id.groups, uint32(g))
	}
	return id
}
func (p *fixtureController) peer(peer string) error {
	s := p.state
	s.mu.Lock()
	expected := "runtime"
	if s.next == 1 {
		expected = "migrator"
	}
	if s.failed || s.active || s.next >= 2 || peer != expected || s.openings >= 4 {
		s.mu.Unlock()
		s.fail()
		return errClient
	}
	s.active = true
	s.observerTaken = false
	s.openings++
	s.mu.Unlock() // consumed BEFORE acquisition
	work, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	if !s.guard(work, "before-owner") {
		return errCleanup
	}
	owner, e := s.ops.helper(work, s.sources, "owner", peer)
	s.recordHelper(owner)
	if e != nil || owner == nil || owner.state.kind != "owner" || owner.state.full != s.full || owner.state.peer != peer || owner.started() != nil {
		return errCleanup
	}
	root := s.ops.root()
	if int64(root.pid) != int64(os.Getpid()) || !root.valid() || root.uid != 0 || root.euid != 0 || root.gid != 0 || root.egid != 0 || !slices.Equal(root.groups, []uint32{0}) {
		return errCleanup
	}
	ids := [2]bridgeIdentity{root, controllerPeerIdentity(owner, s.sources, peer)}
	owner.state.mu.Lock()
	endpoint := owner.state.packet
	owner.state.mu.Unlock()
	attempt, e := freshID()
	if e != nil {
		return e
	}
	binding := bridgeBinding{s.id, attempt, peer, s.target.digest}
	var dialogue *packetDialogue
	dialogue, e = makeProfileDialogue(work, endpoint, bridgeRoot, binding, ids, func(ctx context.Context, stage string) error {
		if !s.guard(ctx, stage) {
			return errCleanup
		}
		// A reaped helper cannot authorize another operation. After observed, no
		// more incoming data is allowed and expected helper EOF/Wait is joined below.
		phase := 0
		if dialogue != nil {
			dialogue.state.machine.mu.Lock()
			phase = dialogue.state.machine.phase
			dialogue.state.machine.mu.Unlock()
		}
		owner.state.mu.Lock()
		reaped := owner.state.waitReturned
		owner.state.mu.Unlock()
		if reaped && phase < 6 {
			return errCleanup
		}
		return nil
	}, nil, s.full)
	if dialogue != nil {
		s.mu.Lock()
		s.wires = append(s.wires, dialogue)
		s.mu.Unlock()
	}
	if e != nil || dialogue.runRoot(func(ctx context.Context, pid int64) error { return p.observe(ctx, peer, binding, pid, dialogue) }) != nil {
		return errCleanup
	}
	candidate, e := owner.candidate()
	if e != nil || !s.guard(work, "after-owner-join") {
		return errCleanup
	}
	s.mu.Lock()
	ok := !s.failed && !s.active && s.observerTaken && s.openings == 2*(s.next+1)
	if ok {
		s.results[s.next] = catalogroles.Result{Bytes: slices.Clone(candidate.Bytes), SHA256: candidate.SHA256}
		s.next++
	}
	s.mu.Unlock()
	if !ok {
		return errCleanup
	}
	return nil
}
func (p *fixtureController) observe(ctx context.Context, peer string, binding bridgeBinding, workerPID int64, dialogue *packetDialogue) error {
	s := p.state
	s.mu.Lock()
	valid := dialogue != nil && len(s.wires) > 0 && s.wires[len(s.wires)-1] == dialogue
	if valid {
		m := dialogue.state.machine
		m.mu.Lock()
		valid = m.phase == 5 && m.half[bridgeOwner] && m.pid == workerPID && m.binding == binding
		m.mu.Unlock()
	}
	if !valid || s.failed || !s.active || s.observerTaken || s.openings != 2*s.next+1 || s.openings >= 4 {
		s.mu.Unlock()
		s.fail()
		return errCleanup
	}
	// The root dialogue invokes this only after worker joins + Owner joined/EOF.
	s.active = false
	s.observerTaken = true
	s.openings++
	s.active = true
	s.mu.Unlock()
	if !s.guard(ctx, "before-observer") {
		return errCleanup
	}
	observer, e := s.ops.helper(ctx, s.sources, "observer", peer)
	s.recordHelper(observer)
	if e != nil || observer == nil || observer.state.kind != "observer" || observer.state.full != s.full || observer.state.peer != peer || observer.started() != nil {
		return errCleanup
	}
	observer.state.mu.Lock()
	endpoint := observer.state.packet
	observer.state.mu.Unlock()
	if sendObserverAdmission(ctx, endpoint, binding, workerPID) != nil || observer.join() != nil || !s.guard(ctx, "after-observer-join") {
		return errCleanup
	}
	observer.state.mu.Lock()
	b := slices.Clone(observer.state.data[:observer.state.used])
	observer.state.mu.Unlock()
	arrival := &observerArrival{}
	if _, e = arrival.Observe(b); e != nil || arrival.EOF() != nil {
		return errCleanup
	}
	pid, e := arrival.ReadyPID()
	if e != nil || pid == workerPID || s.ops.absence(pid) != syscall.ESRCH || !s.guard(ctx, "observer-absence") {
		return errCleanup
	}
	s.mu.Lock()
	s.active = false
	s.mu.Unlock()
	return nil
}
func (p *fixtureController) finish() ([2]catalogroles.Result, error) {
	s := p.state
	s.finishOnce.Do(func() {
		s.mu.Lock()
		started := s.started
		if !started {
			s.started = true
			close(s.done)
		}
		complete := s.next == 2 && s.openings == 4 && !s.active
		s.mu.Unlock()
		if !started || !complete {
			s.fail()
		}
		<-s.done // source/factory/protocol callback return is independent
		ok := s.live()
		for _, w := range s.wires {
			if w.finish() != nil {
				ok = false
			}
		}
		for _, h := range s.helpers {
			if h.join() != nil {
				ok = false
			}
		}
		if ok {
			ok = s.guard(s.ctx, "before-server-stop")
		}
		if s.server != nil {
			stopErr := s.server.stopServer()
			joinErr := s.server.join()
			if stopErr != nil || joinErr != nil {
				ok = false
			}
		}
		if s.sources != nil && s.sources.guard() != nil {
			ok = false
		}
		// Native uncertainty keeps original target/source fences owned for
		// independent outer retirement. Synthetic tests confer no such authority.
		retired := s.ops.synthetic || s.server.originalRetired()
		if retired {
			if s.targetAttempted && s.ops.targetClose() != nil {
				ok = false
			}
			if s.sources != nil && s.sources.close() != nil {
				ok = false
			}
		} else {
			ok = false
		}
		if s.stopWall() {
			close(s.wallDone)
		}
		<-s.wallDone
		s.mu.Lock()
		ok = ok && !s.failed && s.next == 2 && s.openings == 4 && !s.active && liveContext(s.ctx)
		s.mu.Unlock()
		if !ok {
			s.fail()
			s.finishErr = errCleanup
			return
		}
		s.cancel()
		controllerRoots.Lock()
		delete(controllerRoots.held, s)
		controllerRoots.Unlock()
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.finishErr != nil {
		return [2]catalogroles.Result{}, errCleanup
	}
	var out [2]catalogroles.Result
	for i, r := range s.results {
		out[i] = catalogroles.Result{Bytes: slices.Clone(r.Bytes), SHA256: r.SHA256}
	}
	return out, nil
}
