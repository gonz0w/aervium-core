// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

var (
	errHelper         = errors.New("local identity helper rejected")
	errHelperShutdown = errors.New("local identity helper cleanup unconfirmed; process shutdown required")
)

const helperBudget = 5 * time.Second
const helperCleanupReserve = 200 * time.Millisecond
const helperStderrLimit = 4096

// This private engine is not a startup or identity admission API. The future
// native integration must supply live source AND kernel policy revalidation;
// a supplied callback or detached plan is not evidence of either. Keeping this
// engine private prevents callers from substituting commands or custody checks.
type helperExecutor struct {
	mu       sync.Mutex
	unusable bool
	guard    func() error
	command  func(context.Context, []string) *exec.Cmd
	pending  <-chan helperResult
	// Private pure-test seam; fixed constructors always leave nil.
	query func(context.Context, []string, time.Time, time.Duration) ([]byte, error)
}

func newHelperExecutor(guard func() error) *helperExecutor {
	return &helperExecutor{guard: guard, command: getentCommand}
}

// Root is admitted only by the original installer holder, whose guard binds
// unchanged root triplets/groups and retained config/storage/registry sources.
// The executable, environment, sequence and cleanup bounds are identical.
func newInstallerHelperExecutor(guard func() error) *helperExecutor {
	return newHelperExecutor(guard)
}

func helperLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}

func getentCommand(ctx context.Context, args []string) *exec.Cmd {
	// Arguments come from the immutable observation plan. No shell,
	// path search, inherited environment, ExtraFiles or credential override.
	cmd := exec.CommandContext(ctx, "/usr/bin/getent", args...) // #nosec G204 -- fixed executable and validated inventory arguments.
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	return cmd
}

// observe uses the fixed five-second budget. observeWithin permits shorter
// deterministic component tests, never an operator-configurable deadline.
func (e *helperExecutor) observe(ctx context.Context, p *localidentity.Plan) (localidentity.Observations, error) {
	return e.observeWithin(ctx, p, helperBudget)
}

func (e *helperExecutor) observeWithin(ctx context.Context, p *localidentity.Plan, budget time.Duration) (localidentity.Observations, error) {
	if e == nil || !e.mu.TryLock() {
		return localidentity.Observations{}, errHelper
	}
	defer e.mu.Unlock()
	if e.unusable {
		return localidentity.Observations{}, errHelper
	}
	// Every failed sequence is terminal. In particular an unconfirmed wait must
	// never release this engine for another attempt while a child may exist.
	e.unusable = true
	q, err := p.ObservationQueries()
	if err != nil || ctx == nil || ctx.Err() != nil || e.guard == nil || e.command == nil || budget <= 0 || budget > helperBudget {
		return localidentity.Observations{}, errHelper
	}
	deadline := time.Now().Add(budget)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	// Reserve part of the SAME budget for kill/reap/pipe cleanup. Cancellation
	// stops execution immediately; cleanup still has only this original deadline.
	remaining := time.Until(deadline)
	reserve := min(helperCleanupReserve, remaining/4)
	if reserve <= 0 {
		return localidentity.Observations{}, errHelper
	}
	work, cancel := context.WithDeadline(ctx, deadline.Add(-reserve))
	defer cancel()
	var o localidentity.Observations
	for j, args := range q {
		if !helperLive(work) || e.guard() != nil || !helperLive(work) {
			return localidentity.Observations{}, errHelper
		}
		run := e.execute
		if e.query != nil {
			run = e.query
		}
		b, err := run(work, args, deadline, reserve)
		if err != nil {
			return localidentity.Observations{}, err
		}
		if !helperLive(work) || e.guard() != nil || len(b) > localidentity.MaxBytes || p.CheckObservation(j, b) != nil || !helperLive(work) {
			return localidentity.Observations{}, errHelper
		}
		switch {
		case j == 0:
			o.Passwd = b
		case j == 1:
			o.Group = b
		case j < 8:
			o.Accounts[j-2] = b
		default:
			o.Groups[j-8] = b
		}
	}
	if !helperLive(work) || e.guard() != nil || !helperLive(work) {
		return localidentity.Observations{}, errHelper
	}
	e.unusable = false
	return o, nil
}

type helperResult struct {
	stdout   []byte
	ok       bool
	shutdown bool
}

func (e *helperExecutor) execute(ctx context.Context, args []string, deadline time.Time, reserve time.Duration) ([]byte, error) {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := e.command(child, args)
	if cmd == nil {
		return nil, errHelper
	}
	out := &helperBuffer{limit: localidentity.MaxBytes, cancel: cancel}
	diagnostic := &helperBuffer{limit: helperStderrLimit, cancel: cancel}
	cmd.Stdout, cmd.Stderr = out, diagnostic
	// WaitDelay closes inherited pipes if the child exits but descendants keep
	// them open. A wait-delay error rejects even after confirmed pipe cleanup.
	cmd.WaitDelay = min(reserve, max(time.Duration(0), time.Until(deadline)))
	if cmd.WaitDelay <= 0 {
		return nil, errHelper
	}
	done := make(chan helperResult, 1)
	e.pending = done
	go func() {
		if cmd.Start() != nil {
			done <- helperResult{}
			return
		}
		err := cmd.Wait()
		// Wait is the synchronization boundary for both bounded pipe writers.
		// Never expose captured bytes on failure, or inspect them while a writer
		// could still be active. All native/spawn/wait diagnostics stay private.
		ok := err == nil && child.Err() == nil && cmd.ProcessState != nil && cmd.ProcessState.Success() && !out.exceeded && !diagnostic.exceeded && len(diagnostic.bytes) == 0
		if ok {
			done <- helperResult{stdout: out.bytes, ok: true}
		} else {
			// A child that exits while inherited pipes remain open has an
			// unqualified pipe owner. Closing readers is not evidence that
			// every process is gone. Treat WaitDelay as terminal shutdown.
			done <- helperResult{shutdown: cmd.ProcessState == nil || out.interrupted || diagnostic.interrupted || errors.Is(err, exec.ErrWaitDelay)}
		}
	}()
	cleanup := time.NewTimer(max(time.Duration(0), time.Until(deadline)))
	defer cleanup.Stop()
	select {
	case r := <-done:
		e.pending = nil
		if r.shutdown {
			return nil, errHelperShutdown
		}
		if !r.ok || ctx.Err() != nil || !time.Now().Before(deadline) {
			return nil, errHelper
		}
		return r.stdout, nil
	case <-cleanup.C:
		// A delayed Start, Kill, Wait or pipe reader is not reported as reaped.
		// The caller must stop the process; no reusable engine/partial result.
		cancel()
		return nil, errHelperShutdown
	}
}

// One writer per stream, read only after Wait. Storage never exceeds the cap;
// the first over-limit write cancels the child rather than draining indefinitely.
type helperBuffer struct {
	bytes       []byte
	limit       int
	exceeded    bool
	interrupted bool
	cancel      context.CancelFunc
}

// Cmd.Wait preserves an earlier exit error over ErrWaitDelay. Track actual
// reader errors too, so nonzero exit cannot hide forced pipe-reader cleanup.
// The Writer wrapper prevents recursive selection of this ReadFrom method.
func (b *helperBuffer) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{b}, helperPipeReader{r, b})
}

type helperPipeReader struct {
	io.Reader
	buffer *helperBuffer
}

func (r helperPipeReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.buffer.interrupted = true
	}
	return n, err
}

func (b *helperBuffer) Write(p []byte) (int, error) {
	if b.exceeded || len(p) > b.limit-len(b.bytes) {
		b.exceeded = true
		b.cancel()
		return 0, io.ErrShortWrite
	}
	b.bytes = append(b.bytes, p...)
	return len(p), nil
}
