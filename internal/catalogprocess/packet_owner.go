// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/gonz0w/aervium-core/internal/catalogworker"
)

type packetOwner struct{ state *packetOwnerState }
type packetOwnerState struct {
	wire                 *packetDialogue
	worker               *client
	readMu, writeMu      sync.Mutex
	openOnce, finishOnce sync.Once
	pid                  atomic.Int64
	closing              atomic.Bool
	openErr, finishErr   error
	cancel               context.CancelFunc
}

var _ catalogworker.Owner = (*packetOwner)(nil)

func (*packetOwner) String() string     { return "[packet Owner redacted]" }
func (p *packetOwner) GoString() string { return p.String() }

// Takes a private dialogue; worker factory is invoked only AFTER validated root
// admit. Source/kernel/target/parent authority is not created by these callbacks.
// A partial returned Owner still requires Finish, including on constructor error.
func startPacketOwner(wire *packetDialogue, start func(context.Context) (*client, error)) (*packetOwner, error) {
	if wire == nil || wire.state == nil || start == nil || wire.state.local != bridgeOwner {
		return nil, errClient
	}
	s := &packetOwnerState{wire: wire}
	p := &packetOwner{state: s}
	w := wire.state
	w.mu.Lock()
	started := w.ownerStarted
	w.ownerStarted = true
	accepted := w.initialAccepted
	w.mu.Unlock()
	if started {
		w.fail()
		return p, errClient
	}
	if !accepted && wire.receive(w.ctx) != nil {
		return p, errClient
	}
	work, cancel, e := wire.effective(w.ctx)
	s.cancel = cancel
	if e != nil {
		w.fail()
		return p, errClient
	}
	w.opMu.Lock()
	ok := w.check(work, "before-worker")
	if ok {
		s.worker, e = start(work)
		w.mu.Lock()
		w.worker = s.worker
		w.mu.Unlock()
		ok = e == nil && s.worker != nil && w.check(work, "after-worker")
	}
	w.opMu.Unlock()
	if !ok {
		w.fail()
		return p, errClient
	}
	return p, nil
}
func (p *packetOwner) Read(ctx context.Context, b []byte) (int, error) {
	s := p.state
	w := s.wire.state
	if !s.readMu.TryLock() {
		w.fail()
		return 0, errClient
	}
	defer s.readMu.Unlock()
	if s.closing.Load() || s.worker == nil || len(b) == 0 || !w.check(ctx, "before-worker-read") {
		w.fail()
		return 0, errClient
	}
	n, e := s.worker.read(ctx, b)
	if e != nil && e != io.EOF {
		w.fail()
		return 0, errClient
	}
	s.openOnce.Do(func() {
		s.worker.mu.Lock()
		pid, e := s.worker.arrival.ReadyPID()
		s.worker.mu.Unlock()
		if e != nil || !w.check(ctx, "worker-ready") || s.wire.send(ctx, "opened", map[string]any{"backend_pid": pid}) != nil {
			s.openErr = errClient
			w.fail()
			return
		}
		s.pid.Store(pid)
	})
	if s.openErr != nil || !w.check(ctx, "after-worker-read") {
		w.fail()
		return 0, errClient
	}
	return n, e
}
func (p *packetOwner) Write(ctx context.Context, b []byte) (int, error) {
	s := p.state
	w := s.wire.state
	if !s.writeMu.TryLock() {
		w.fail()
		return 0, errClient
	}
	defer s.writeMu.Unlock()
	if s.closing.Load() || s.worker == nil || !w.machine.commandBytesValid(b) || s.pid.Load() <= 0 || !w.check(ctx, "before-command") {
		w.fail()
		return 0, errClient
	}
	work, cancel, e := s.wire.effective(ctx)
	if e != nil {
		w.fail()
		return 0, errClient
	}
	defer cancel()
	d, _ := work.Deadline()
	if s.wire.send(work, "permit", map[string]any{"command": w.machine.labelBytes(b), "deadline_unix_ns": d.UnixNano()}) != nil || s.wire.receive(work) != nil {
		return 0, errClient
	}
	grant, stop, e := s.wire.effective(work)
	if e != nil {
		w.fail()
		return 0, errClient
	}
	defer stop()
	// No worker command is written until the independently received acknowledgement.
	n, e := s.worker.write(grant, b)
	if e != nil || !w.check(grant, "after-command") {
		w.fail()
		return 0, errClient
	}
	return n, nil
}
func (p *packetOwner) Finish(ctx context.Context, pid int64, graceful bool) error {
	s := p.state
	w := s.wire.state
	s.finishOnce.Do(func() {
		s.closing.Store(true)
		valid := graceful && pid > 0 && pid == s.pid.Load() && w.check(ctx, "before-worker-join")
		if !valid {
			s.wire.terminate(ctx, "cleanup")
		}
		s.readMu.Lock()
		defer s.readMu.Unlock()
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		if s.worker == nil || s.worker.join() != nil || !valid || !w.check(ctx, "after-worker-join") {
			s.wire.terminate(ctx, "cleanup")
			s.finishErr = errCleanup
		} else {
			work, cancel, e := s.wire.effective(ctx)
			if e == nil {
				d, _ := work.Deadline()
				e = s.wire.send(work, "joined", map[string]any{"backend_pid": pid, "deadline_unix_ns": d.UnixNano()})
				if e == nil {
					e = s.wire.half(work, true)
				}
				if e == nil {
					e = s.wire.receive(work)
				}
				if e == nil {
					e = s.wire.half(work, false)
				}
				cancel()
			}
			if e != nil {
				w.fail()
				s.finishErr = errCleanup
			}
		}
		if s.wire.finish() != nil {
			s.finishErr = errCleanup
		}
		if s.cancel != nil {
			s.cancel()
		}
	})
	w.mu.Lock()
	failed := w.failed
	w.mu.Unlock()
	if failed {
		return errCleanup
	}
	return s.finishErr
}
