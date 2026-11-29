// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"slices"
	"sync"
	"syscall"
	"time"
)

// Only this private synthetic composition exists. Callbacks/metadata supplied to
// it NEVER establish native kernel/source/target/VM authority. A native launcher
// needs separately reviewed installed binary/ABI/FD/driver authority; no exported
// constructor or product/operator caller can substitute these test seams.
type hostFixtureHooks struct {
	synthetic   bool
	target      string
	identities  [3]bridgeIdentity
	worker      func(context.Context, string) (hooks, error)
	observer    func(context.Context, string, int64) (hooks, error)
	guard       func(string, string) error
	absence     func(int64) syscall.Errno
	bridgeClose func() error
	teardown    func() error
	packet      func(bridgeDirection, []byte) []byte
}

var fixtureRoots = struct {
	sync.Mutex
	held map[*hostFixture]struct{}
}{held: make(map[*hostFixture]struct{})}

type hostFixture struct {
	mu                               sync.Mutex
	ctx                              context.Context
	cancel                           context.CancelFunc
	h                                hostFixtureHooks
	id                               string
	attempts                         []*fixtureAttempt
	active                           *fixtureAttempt
	next, openings                   int
	full                             bool
	failed, closing                  bool
	results                          [2]catalogroles.Result
	terminal, wallDone, teardownDone chan struct{}
	stopWall                         func() bool
	teardownOnce, finishOnce         sync.Once
	teardownErr, finishErr           error
}

func (*hostFixture) String() string     { return "[host fixture redacted]" }
func (f *hostFixture) GoString() string { return f.String() }

type attemptWatch struct {
	stop   func() bool
	done   chan struct{}
	cancel context.CancelFunc
}
type fixtureAttempt struct {
	f                *hostFixture
	ctx              context.Context
	cancel           context.CancelFunc
	peer             string
	bridge           *bridgeMachine
	worker, observer *client
	done             chan struct{}
	watches          []attemptWatch
	deadline         time.Time
	observerTaken    bool
}

func (*fixtureAttempt) String() string     { return "[fixture attempt redacted]" }
func (a *fixtureAttempt) GoString() string { return a.String() }
func freshID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", errClient
	}
	return hex.EncodeToString(b[:]), nil
}
func newHostFixture(ctx context.Context, h hostFixtureHooks) (*hostFixture, error) {
	if ctx == nil || ctx.Err() != nil || !h.synthetic || !fixedHex(h.target, 64) || !h.identities[0].valid() || !h.identities[1].valid() || !h.identities[2].valid() || h.identities[0].uid != 0 || h.identities[1].uid == 0 || h.identities[2].uid == 0 || h.identities[1].uid == h.identities[2].uid || h.worker == nil || h.observer == nil || h.guard == nil || h.absence == nil || h.bridgeClose == nil || h.teardown == nil {
		return nil, errClient
	}
	for i := range h.identities {
		h.identities[i].groups = slices.Clone(h.identities[i].groups)
	}
	work, cancel := context.WithTimeout(ctx, 30*time.Second)
	f := &hostFixture{ctx: work, cancel: cancel, h: h, terminal: make(chan struct{}), wallDone: make(chan struct{}), teardownDone: make(chan struct{})}
	fixtureRoots.Lock()
	if len(fixtureRoots.held) != 0 {
		fixtureRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	fixtureRoots.held[f] = struct{}{}
	fixtureRoots.Unlock()
	f.stopWall = context.AfterFunc(work, func() { defer close(f.wallDone); f.fail() })
	id, e := freshID()
	if e != nil || work.Err() != nil {
		f.fail()
		return f, errClient
	}
	f.id = id
	return f, nil
}
func (f *hostFixture) fail() {
	f.mu.Lock()
	if !f.failed {
		f.failed = true
		close(f.terminal)
	}
	f.mu.Unlock()
	f.cancel()
	f.beginTeardown()
}
func (f *hostFixture) beginTeardown() {
	f.teardownOnce.Do(func() {
		go func() {
			e := f.h.teardown()
			f.mu.Lock()
			if e != nil {
				f.teardownErr = errCleanup
			}
			f.mu.Unlock()
			if e != nil {
				f.fail()
			}
			close(f.teardownDone)
		}()
	})
}
func (f *hostFixture) guard(peer, stage string, ctx context.Context) error {
	if !liveContext(ctx) || !liveContext(f.ctx) || f.h.guard(peer, stage) != nil || !liveContext(ctx) || !liveContext(f.ctx) {
		f.fail()
		return errCleanup
	}
	return nil
}
func (a *fixtureAttempt) watch(ctx context.Context, cancel context.CancelFunc) {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); a.f.fail() })
	a.watches = append(a.watches, attemptWatch{stop: stop, done: done, cancel: cancel})
}
func (a *fixtureAttempt) tightenWatch(d time.Time) {
	if d.Before(a.deadline) {
		a.deadline = d
		work, cancel := context.WithDeadline(a.ctx, d)
		a.watch(work, cancel)
	}
}
func (a *fixtureAttempt) end() {
	for _, w := range a.watches {
		if w.stop() {
			close(w.done)
		}
		<-w.done
		if w.cancel != nil {
			w.cancel()
		}
	}
	a.cancel()
	close(a.done)
}
func (f *hostFixture) collect(ctx context.Context, peer string) (catalogroles.Result, error) {
	f.mu.Lock()
	expected := "aervium_runtime"
	if f.next == 1 {
		expected = "aervium_migrator"
	}
	if f.failed || f.closing || f.ctx.Err() != nil || f.active != nil || f.next >= 2 || peer != expected || ctx == nil || ctx.Err() != nil {
		f.mu.Unlock()
		f.fail()
		return catalogroles.Result{}, errClient
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	a := &fixtureAttempt{f: f, ctx: work, cancel: cancel, peer: peer, done: make(chan struct{})}
	a.deadline, _ = work.Deadline()
	index := f.next
	f.active = a
	f.attempts = append(f.attempts, a)
	f.openings++ // conservative opening-slot reservation before any factory/Start
	f.mu.Unlock()
	// All operations, including blocked factories and bridge/observer callbacks,
	// belong to this attempt until collect returns and end joins every watch.
	a.watch(work, nil)
	a.watch(f.ctx, nil)
	defer func() { a.end(); f.mu.Lock(); f.active = nil; f.mu.Unlock() }()
	id, e := freshID()
	if e != nil {
		f.fail()
		return catalogroles.Result{}, errClient
	}
	selected := "runtime"
	if peer == "aervium_migrator" {
		selected = "migrator"
	}
	a.bridge, e = newProfileBridge(work, bridgeBinding{fixture: f.id, attempt: id, peer: selected, target: f.h.target}, [2]bridgeIdentity{f.h.identities[0], f.h.identities[index+1]}, f.full)
	if e != nil {
		f.fail()
		return catalogroles.Result{}, errClient
	}
	a.bridge.packet = f.h.packet
	if a.bridge.message(bridgeRoot, "admit", map[string]any{"deadline_unix_ns": a.deadline.UnixNano(), "target_sha256": f.h.target}) != nil || f.guard(peer, "before-worker", work) != nil {
		f.fail()
		return catalogroles.Result{}, errClient
	}
	h, e := f.h.worker(work, peer)
	if e != nil || work.Err() != nil || f.ctx.Err() != nil {
		f.fail()
		return catalogroles.Result{}, errClient
	}
	if f.full {
		a.worker, e = startFullFramedClient(work, h)
	} else {
		a.worker, e = startFramedClient(work, h)
	}
	if e != nil {
		f.fail()
		if a.worker != nil {
			_ = a.worker.join()
		}
		return catalogroles.Result{}, errCleanup
	}
	o := &fixtureOwner{attempt: a}
	session, e := newFixtureSession(work, o, f.full)
	if e != nil {
		f.fail()
		if session != nil {
			_ = session.Close()
		} else {
			_ = o.Finish(work, 0, false)
		}
		return catalogroles.Result{}, errCleanup
	}
	result, e := collectFixtureProfile(work, peer, session, f.full)
	if e != nil || !a.bridge.complete() || f.guard(peer, "candidate", work) != nil {
		f.fail()
		return catalogroles.Result{}, errCleanup
	}
	f.mu.Lock()
	ok := !f.failed && !f.closing && f.active == a && f.openings <= 4 && a.bridge.live()
	if ok {
		f.results[f.next] = catalogroles.Result{Bytes: append([]byte(nil), result.Bytes...), SHA256: result.SHA256}
		f.next++
	}
	f.mu.Unlock()
	if !ok {
		f.fail()
		return catalogroles.Result{}, errCleanup
	}
	return result, nil
}
func (f *hostFixture) reserveObserver(a *fixtureAttempt) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed || f.closing || f.active != a || a.observerTaken || f.openings >= 4 || a.worker == nil {
		return errCleanup
	}
	a.observerTaken = true
	f.openings++
	return nil
}

// finish owns the independent teardown and every host collection/callback join.
// A terminal status can be reported via terminal while finish remains blocked.
// Failure remains rooted even after late callbacks; tests alone have a reset.
func (f *hostFixture) finish() ([2]catalogroles.Result, error) {
	f.finishOnce.Do(func() {
		f.mu.Lock()
		f.closing = true
		failed := f.failed || f.next != 2
		attempts := append([]*fixtureAttempt(nil), f.attempts...)
		f.mu.Unlock()
		if failed {
			f.fail()
		}
		f.beginTeardown()
		<-f.teardownDone
		for _, a := range attempts {
			<-a.done
		}
		if f.stopWall() {
			close(f.wallDone)
		}
		<-f.wallDone
		f.mu.Lock()
		ok := !f.failed && f.teardownErr == nil && f.ctx.Err() == nil && f.next == 2 && f.openings == 4
		f.mu.Unlock()
		// Source checks still happen under the original outer wall after actual joins.
		if ok {
			ok = f.guard("fixture", "final", f.ctx) == nil
		}
		ok = ok && liveContext(f.ctx)
		if ok {
			f.cancel()
			fixtureRoots.Lock()
			delete(fixtureRoots.held, f)
			fixtureRoots.Unlock()
		} else {
			f.fail()
			f.finishErr = errCleanup
		}
	})
	if f.finishErr != nil {
		return [2]catalogroles.Result{}, f.finishErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var result [2]catalogroles.Result
	for i, r := range f.results {
		result[i] = catalogroles.Result{Bytes: append([]byte(nil), r.Bytes...), SHA256: r.SHA256}
	}
	return result, nil
}

func liveContext(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}
