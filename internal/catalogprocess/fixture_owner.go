// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
	"io"
	"sync"
	"sync/atomic"
	"syscall"
)

type fixtureOwner struct {
	attempt              *fixtureAttempt
	readMu, writeMu      sync.Mutex
	openOnce, finishOnce sync.Once
	pid                  atomic.Int64
	closing              atomic.Bool
	openErr, finishErr   error
}

var _ catalogworker.Owner = (*fixtureOwner)(nil)

func (*fixtureOwner) String() string     { return "[host fixture owner redacted]" }
func (o *fixtureOwner) GoString() string { return o.String() }
func (o *fixtureOwner) fail()            { o.attempt.bridge.fail(); o.attempt.f.fail(); o.attempt.worker.fail() }
func (o *fixtureOwner) Read(ctx context.Context, b []byte) (int, error) {
	if !o.readMu.TryLock() {
		o.fail()
		return 0, errClient
	}
	defer o.readMu.Unlock()
	if o.closing.Load() || len(b) == 0 {
		o.fail()
		return 0, errClient
	}
	n, e := o.attempt.worker.read(ctx, b)
	if e != nil && e != io.EOF {
		o.fail()
		return 0, errClient
	}
	o.openOnce.Do(func() {
		a := o.attempt
		a.worker.mu.Lock()
		pid, err := a.worker.arrival.ReadyPID()
		a.worker.mu.Unlock()
		if err != nil || a.f.guard(a.peer, "after-worker-start", ctx) != nil || a.bridge.message(bridgeOwner, "opened", map[string]any{"backend_pid": pid}) != nil {
			o.openErr = errClient
			o.fail()
			return
		}
		o.pid.Store(pid)
	})
	if o.openErr != nil || !o.attempt.bridge.live() {
		o.fail()
		return 0, errClient
	}
	return n, e
}
func (o *fixtureOwner) Write(ctx context.Context, b []byte) (int, error) {
	if !o.writeMu.TryLock() {
		o.fail()
		return 0, errClient
	}
	defer o.writeMu.Unlock()
	a := o.attempt
	if o.closing.Load() || !a.bridge.commandBytesValid(b) || o.pid.Load() <= 0 || a.f.guard(a.peer, "before-command", ctx) != nil {
		o.fail()
		return 0, errClient
	}
	work, cancel, e := a.bridge.effective(ctx)
	if e != nil {
		o.fail()
		return 0, errClient
	}
	defer cancel()
	d, _ := work.Deadline()
	a.tightenWatch(d)
	if a.bridge.message(bridgeOwner, "permit", map[string]any{"command": a.bridge.labelBytes(b), "deadline_unix_ns": d.UnixNano()}) != nil {
		o.fail()
		return 0, errClient
	}
	grant, stop, e := a.bridge.effective(work)
	if e != nil {
		o.fail()
		return 0, errClient
	}
	defer stop()
	d, _ = grant.Deadline()
	if a.bridge.message(bridgeRoot, "permitted", map[string]any{"command": a.bridge.labelBytes(b), "deadline_unix_ns": d.UnixNano()}) != nil {
		o.fail()
		return 0, errClient
	}
	n, e := a.worker.write(grant, b)
	if e != nil || a.f.guard(a.peer, "after-command", grant) != nil {
		o.fail()
		return 0, errClient
	}
	return n, nil
}
func (o *fixtureOwner) Finish(ctx context.Context, pid int64, graceful bool) error {
	o.finishOnce.Do(func() {
		o.closing.Store(true)
		a := o.attempt
		valid := graceful && pid > 0 && pid == o.pid.Load() && ctx != nil && ctx.Err() == nil && a.bridge.live()
		if !valid {
			o.fail()
		}
		// Wake cancellation before joining any blocked private bridge/source method.
		o.readMu.Lock()
		defer o.readMu.Unlock()
		o.writeMu.Lock()
		defer o.writeMu.Unlock()
		if a.worker.join() != nil || !valid || a.f.guard(a.peer, "after-worker-join", ctx) != nil {
			o.fail()
			o.finishErr = errCleanup
			return
		}
		work, cancel, e := a.bridge.effective(ctx)
		if e != nil {
			o.fail()
			o.finishErr = errCleanup
			return
		}
		defer cancel()
		d, _ := work.Deadline()
		if a.bridge.message(bridgeOwner, "joined", map[string]any{"backend_pid": pid, "deadline_unix_ns": d.UnixNano()}) != nil || a.bridge.closeHalf(bridgeOwner) != nil || o.observe(work, pid) != nil {
			o.fail()
			o.finishErr = errCleanup
			return
		}
		if a.bridge.message(bridgeRoot, "observed", map[string]any{"backend_pid": pid}) != nil || a.bridge.closeHalf(bridgeRoot) != nil {
			o.fail()
			o.finishErr = errCleanup
			return
		}
		// This owned synchronous seam models bridge descriptor/I/O/watch joining;
		// a delayed close stays inside Finish and the outer fixture lease.
		if a.f.h.bridgeClose() != nil || !a.bridge.complete() || a.f.guard(a.peer, "before-finish", work) != nil {
			o.fail()
			o.finishErr = errCleanup
		}
	})
	return o.finishErr
}
func (o *fixtureOwner) observe(ctx context.Context, workerPID int64) error {
	a := o.attempt
	f := a.f
	if f.reserveObserver(a) != nil || f.guard(a.peer, "before-observer", ctx) != nil {
		return errCleanup
	}
	h, e := f.h.observer(ctx, a.peer, workerPID)
	if e != nil || ctx.Err() != nil || f.ctx.Err() != nil {
		return errCleanup
	}
	c, e := startObserverClient(ctx, h)
	a.observer = c
	if e != nil {
		f.fail()
		if c != nil {
			_ = c.join()
		}
		return errCleanup
	}
	var buf [512]byte
	for {
		_, e = c.read(ctx, buf[:])
		if e == io.EOF {
			break
		}
		if e != nil {
			f.fail()
			_ = c.join()
			return errCleanup
		}
	}
	if c.join() != nil || f.guard(a.peer, "after-observer-join", ctx) != nil {
		return errCleanup
	}
	c.mu.Lock()
	observerPID, e := c.arrival.ReadyPID()
	c.mu.Unlock()
	if e != nil || observerPID <= 0 || observerPID == workerPID || ctx.Err() != nil || !a.bridge.live() {
		return errCleanup
	}
	// The injected OS observation is scheduling evidence only. No supplied errno
	// admits native authority; that constructor remains absent. Only ESRCH passes.
	absence := f.h.absence(observerPID)
	if absence != syscall.ESRCH || ctx.Err() != nil || !a.bridge.live() || f.guard(a.peer, "observer-absence", ctx) != nil {
		return errCleanup
	}
	return nil
}
