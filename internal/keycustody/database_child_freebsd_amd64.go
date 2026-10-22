// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
)

type databasePipe struct {
	file    *os.File
	called  bool
	outcome error
}

func (p *databasePipe) close() error {
	if p.file != nil && !p.called {
		p.called = true
		p.outcome = p.file.Close()
	}
	return p.outcome
}

type databaseWait struct {
	err    error
	exited bool
	code   int
}
type nativeDatabaseChild struct {
	ctx                               context.Context
	sources                           databaseSources
	attemptDeadline                   time.Time
	checks                            int
	cmd                               *exec.Cmd
	pipes                             [6]databasePipe // stdin R/W, stdout R/W, stderr R/W
	wait                              chan databaseWait
	diagnostic                        chan error
	stop                              func() bool
	hookDone                          chan struct{}
	killFailed                        atomic.Bool
	stderrSeen                        atomic.Bool
	started, joined, ready, uncertain bool
	closeOnce                         sync.Once
	closeErr                          error
}

func newDatabaseChild(sources databaseSources) databaseChild {
	return &nativeDatabaseChild{sources: sources}
}

func (p *nativeDatabaseChild) start(ctx context.Context, request []byte) (databaseworker.Response, error) {
	if p.started || p.cmd != nil || ctx == nil || ctx.Err() != nil || len(request) < 5 || len(request) > databaseworker.MaxRequestBytes+4 {
		return 0, errIdentityOwner
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 60*time.Second {
		return 0, errIdentityOwner
	}
	p.ctx = ctx
	if p.beginAttempt(ctx) != nil {
		return 0, errIdentityOwner
	}
	for i := 0; i < len(p.pipes); i += 2 {
		r, w, e := os.Pipe()
		p.pipes[i].file = r
		p.pipes[i+1].file = w
		if e != nil {
			p.uncertain = true
			return 0, errIdentityLifetimeShutdown
		}
		if !databasePipeFlags(r) || !databasePipeFlags(w) {
			return 0, errIdentityOwner
		}
	}
	// Fixed path, identity, argv and exact private environment. No shell,
	// credential switch, inherited source/lock/key FD, ExtraFiles or PATH search.
	p.cmd = exec.Command(databaseWorkerPath) // #nosec G204 -- fixed independently inspected installed image and no arguments.
	p.cmd.Dir = "/"
	p.cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", databaseworker.DeadlineEnvironment + "=" + strconv.FormatInt(d.UnixNano(), 10)}
	p.cmd.Stdin = p.pipes[0].file
	p.cmd.Stdout = p.pipes[3].file
	p.cmd.Stderr = p.pipes[5].file
	if ctx.Err() != nil || p.sources == nil || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) {
		return 0, errIdentityOwner
	}
	if e := p.cmd.Start(); e != nil {
		// Start errors can have partial process state; never retry or infer no
		// child solely from an error. Retain any original process for shutdown.
		if p.cmd.Process != nil {
			p.started = true
			p.uncertain = true
		}
		return 0, errIdentityLifetimeShutdown
	}
	p.started = true
	p.wait = make(chan databaseWait, 1)
	p.diagnostic = make(chan error, 1)
	p.hookDone = make(chan struct{})
	p.stop = context.AfterFunc(ctx, func() {
		defer close(p.hookDone)
		if e := p.cmd.Process.Kill(); e != nil && !errors.Is(e, os.ErrProcessDone) {
			p.killFailed.Store(true)
		}
	})
	go func() {
		e := p.cmd.Wait()
		state := p.cmd.ProcessState
		result := databaseWait{err: e, code: -1}
		if state != nil {
			result.exited = state.Exited()
			result.code = state.ExitCode()
		}
		p.wait <- result
	}()
	if p.pipes[4].file.SetReadDeadline(d) != nil {
		p.uncertain = true
		return 0, errIdentityLifetimeShutdown
	}
	go func() {
		var b [1]byte
		n, e := p.pipes[4].file.Read(b[:])
		if n > 0 {
			p.stderrSeen.Store(true)
			_ = p.cmd.Process.Kill()
			e = errIdentityOwner
		} else if e == io.EOF {
			e = nil
		} else if e == nil {
			e = errIdentityOwner
		}
		p.diagnostic <- e
	}()
	// Close originals copied into the child, exactly once. Each parent reader/
	// writer is independently retained and closed only after the original join.
	for _, i := range []int{0, 3, 5} {
		if p.pipes[i].close() != nil {
			p.uncertain = true
			return 0, errIdentityLifetimeShutdown
		}
	}
	if p.sources.revalidate() != nil {
		return 0, errIdentityOwner
	}
	if e := p.deadlines(ctx); e != nil {
		return 0, e
	}
	n, e := p.pipes[1].file.Write(request)
	if e != nil || n != len(request) {
		return 0, errIdentityOwner
	}
	response, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil {
		return 0, errIdentityOwner
	}
	if response == databaseworker.Ready {
		if !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) {
			return 0, errIdentityOwner
		}
		p.ready = true
		return response, nil
	}
	exit := 2
	if response == databaseworker.Busy {
		exit = 4
	} else if response == databaseworker.CleanupUnconfirmed {
		exit = 3
	} else if response != databaseworker.Rejected {
		return 0, errIdentityOwner
	}
	if p.expectEOF() != nil || p.join(ctx, exit) != nil {
		return 0, errIdentityLifetimeShutdown
	}
	if response == databaseworker.CleanupUnconfirmed {
		p.uncertain = true
		return response, errIdentityLifetimeShutdown
	}
	if p.finishPipes() != nil {
		return 0, errIdentityLifetimeShutdown
	}
	if response == databaseworker.Busy {
		return response, nil
	}
	return response, errIdentityOwner
}

func databasePipeFlags(f *os.File) bool {
	if f == nil {
		return false
	}
	raw, e := f.SyscallConn()
	if e != nil {
		return false
	}
	good := false
	e = raw.Control(func(fd uintptr) {
		var s syscall.Stat_t
		clo, _, ce := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		flags, _, fe := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
		good = ce == 0 && fe == 0 && clo&syscall.FD_CLOEXEC != 0 && flags&syscall.O_NONBLOCK != 0 && syscall.Fstat(int(fd), &s) == nil && s.Mode&syscall.S_IFMT == syscall.S_IFIFO
	})
	return e == nil && good
}

func (p *nativeDatabaseChild) beginAttempt(ctx context.Context) error {
	if ctx != p.ctx {
		return errIdentityOwner
	}
	d, err := databaseAttemptDeadline(ctx, time.Now())
	if err != nil {
		return err
	}
	p.attemptDeadline = d
	return nil
}
func (p *nativeDatabaseChild) deadlines(ctx context.Context) error {
	if ctx != p.ctx || !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) {
		return errIdentityOwner
	}
	d := p.attemptDeadline
	if p.pipes[1].file.SetWriteDeadline(d) != nil || p.pipes[2].file.SetReadDeadline(d) != nil {
		return errIdentityOwner
	}
	return nil
}

func (p *nativeDatabaseChild) noPrefetch() error {
	// Observe the original nonblocking pipe directly before sending a command.
	// Any queued byte, EOF or unexpected syscall result invalidates the phase.
	file := p.pipes[2].file
	if file == nil {
		return errIdentityOwner
	}
	raw, e := file.SyscallConn()
	if e != nil {
		return errIdentityOwner
	}
	empty := false
	e = raw.Control(func(fd uintptr) {
		var b [1]byte
		n, e := syscall.Read(int(fd), b[:])
		empty = emptyDatabasePipe(n, e)
	})
	if e != nil || !empty {
		return errIdentityOwner
	}
	return nil
}

func (p *nativeDatabaseChild) verify(ctx context.Context) (databaseworker.Response, error) {
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || p.beginAttempt(ctx) != nil || p.sources == nil || p.sources.revalidate() != nil || p.noPrefetch() != nil || p.deadlines(ctx) != nil {
		return 0, errIdentityOwner
	}
	next, ok := reserveDatabaseCheck(p.checks)
	if !ok {
		return 0, errIdentityOwner
	}
	p.checks = next
	n, e := p.pipes[1].file.Write([]byte{'V'})
	if e != nil || n != 1 {
		return 0, errIdentityOwner
	}
	response, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil || response != databaseworker.Checked || !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) {
		return 0, errIdentityOwner
	}
	return response, nil
}
func (p *nativeDatabaseChild) expectEOF() error {
	var b [1]byte
	n, e := p.pipes[2].file.Read(b[:])
	if n != 0 || e != io.EOF {
		return errIdentityOwner
	}
	return nil
}
func (p *nativeDatabaseChild) join(ctx context.Context, exit int) error {
	if p.wait == nil || p.diagnostic == nil || ctx == nil {
		return errIdentityLifetimeShutdown
	}
	if p.attemptDeadline.IsZero() {
		return errIdentityLifetimeShutdown
	}
	work, cancel := context.WithDeadline(ctx, p.attemptDeadline)
	defer cancel()
	select {
	case result := <-p.wait:
		if !result.exited || result.code != exit || exit == 0 && result.err != nil {
			return errIdentityLifetimeShutdown
		}
	case <-work.Done():
		return errIdentityLifetimeShutdown
	}
	select {
	case e := <-p.diagnostic:
		if e != nil {
			return errIdentityLifetimeShutdown
		}
	case <-work.Done():
		return errIdentityLifetimeShutdown
	}
	if p.stop != nil && p.stop() {
		close(p.hookDone)
	}
	if p.hookDone != nil {
		select {
		case <-p.hookDone:
		case <-work.Done():
			return errIdentityLifetimeShutdown
		}
	}
	if p.killFailed.Load() || p.stderrSeen.Load() || !databaseJoinLive(ctx, work) {
		return errIdentityLifetimeShutdown
	}
	p.joined = true
	return nil
}
func (p *nativeDatabaseChild) finishPipes() error {
	for i := len(p.pipes) - 1; i >= 0; i-- {
		if p.pipes[i].close() != nil {
			p.uncertain = true
		}
	}
	if p.uncertain {
		return errIdentityLifetimeShutdown
	}
	return nil
}
func (p *nativeDatabaseChild) close(ctx context.Context) error {
	p.closeOnce.Do(func() {
		if p.joined {
			p.closeErr = p.finishPipes()
			return
		} // completed Busy survives caller cancellation
		if !p.started {
			p.closeErr = p.finishPipes()
			return
		}
		graceful := p.ready && !p.uncertain && ctx != nil && ctx == p.ctx && ctx.Err() == nil && p.beginAttempt(ctx) == nil && p.sources != nil && p.sources.revalidate() == nil && p.noPrefetch() == nil && p.deadlines(ctx) == nil
		if graceful {
			n, e := p.pipes[1].file.Write([]byte{'C'})
			if e != nil || n != 1 || p.pipes[1].close() != nil {
				graceful = false
			}
			if graceful {
				r, e := databaseworker.ReadResponse(p.pipes[2].file)
				graceful = e == nil && r == databaseworker.Closed && p.expectEOF() == nil
			}
			if graceful {
				graceful = p.join(ctx, 0) == nil
			}
		}
		if !graceful {
			// Kill only the original owned process. A reap cannot replace the
			// missing positive DB release; all outer ownership remains retained.
			if p.cmd != nil && p.cmd.Process != nil {
				_ = p.cmd.Process.Kill()
			}
			p.uncertain = true
			p.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
			return
		}
		p.closeErr = p.finishPipes()
		if p.closeErr != nil {
			retainIdentityShutdown(p)
		}
	})
	return p.closeErr
}
