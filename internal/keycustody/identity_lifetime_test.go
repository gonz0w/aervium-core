// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureLifetime(t *testing.T, ctx context.Context, release func() error) *identityLifetime {
	t.Helper()
	l, err := newIdentityLifetime(ctx, release)
	if l == nil || err != nil {
		t.Fatal("lifetime fixture rejected")
	}
	t.Cleanup(func() { forgetIdentityShutdownFixture(l.state) })
	return l
}

func beginLifetime(t *testing.T, l *identityLifetime) context.Context {
	t.Helper()
	ctx, err := l.begin()
	if ctx == nil || err != nil {
		t.Fatal("lifetime operation rejected")
	}
	return ctx
}

func awaitLifetime(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("lifetime fixture did not complete")
	}
}

func requireLifetimeTerminal(t *testing.T, l *identityLifetime, phase identityLifetimePhase) {
	t.Helper()
	awaitLifetime(t, l.state.done)
	awaitLifetime(t, l.state.hookDone)
	l.state.mu.Lock()
	defer l.state.mu.Unlock()
	if l.state.phase != phase || l.state.ctx.Err() == nil {
		t.Fatal("wrong terminal lifetime")
	}
}

func TestIdentityLifetimeInvalid(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()
	var releases atomic.Int32
	for _, ctx := range []context.Context{nil, canceled, expired} {
		if l, err := newIdentityLifetime(ctx, func() error { releases.Add(1); return nil }); l != nil || err != errIdentityLifetime {
			t.Fatal("invalid caller context admitted")
		}
	}
	if l, err := newIdentityLifetime(context.Background(), nil); l != nil || err != errIdentityLifetime || releases.Load() != 0 {
		t.Fatal("invalid factory acquired resources")
	}
	for _, l := range []*identityLifetime{nil, {}} {
		if ctx, err := l.begin(); ctx != nil || err != errIdentityLifetime || l.close() != errIdentityLifetime {
			t.Fatal("nil/zero scheduling state accepted")
		}
	}
}

func TestIdentityLifetimeCopiesAndOverlap(t *testing.T) {
	var releases atomic.Int32
	l := fixtureLifetime(t, context.Background(), func() error { releases.Add(1); return nil })
	ctx := beginLifetime(t, l)
	copied := *l
	if other, err := copied.begin(); other != nil || err != errIdentityLifetime || ctx.Err() != nil {
		t.Error("overlap affected the active operation")
	}
	if l.finish(nil) != nil {
		t.Fatal("overlap invalidated successful completion")
	}
	for _, value := range []any{l, *l} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(format, value) != "[identity lifetime redacted]" {
				t.Fatal("lifetime formatting exposed state")
			}
		}
	}
	for index := 0; index < 4; index++ {
		beginLifetime(t, &copied)
		if copied.finish(nil) != nil {
			t.Fatal("live scheduling operation rejected")
		}
	}
	if copied.close() != nil || l.close() != nil || releases.Load() != 1 {
		t.Fatal("copied lifetime did not share one release")
	}
	if ctx, err := l.begin(); ctx != nil || err != errIdentityLifetime {
		t.Fatal("closed state permitted another operation")
	}
	requireLifetimeTerminal(t, l, identityClosed)
}

func TestIdentityLifetimeCloseBeforeCompletion(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(fmt.Sprintf("live-%t", live), func(t *testing.T) {
			var releases atomic.Int32
			l := fixtureLifetime(t, context.Background(), func() error { releases.Add(1); return nil })
			if live {
				beginLifetime(t, l)
				if l.finish(nil) != nil {
					t.Fatal("live fixture rejected")
				}
			}
			ctx := beginLifetime(t, l)
			result := make(chan error, 1)
			copied := *l
			go func() { result <- copied.close() }()
			awaitLifetime(t, ctx.Done()) // Close cancels before waiting on us.
			if releases.Load() != 0 {
				t.Error("released before the operation finished")
			}
			if l.finish(nil) != errIdentityLifetime || <-result != nil || releases.Load() != 1 {
				t.Fatal("close permitted late success or duplicate cleanup")
			}
			requireLifetimeTerminal(t, l, identityClosed)
		})
	}
}

func TestIdentityLifetimeCallerCancellation(t *testing.T) {
	for _, live := range []bool{false, true} {
		for _, busy := range []bool{false, true} {
			t.Run(fmt.Sprintf("live-%t/busy-%t", live, busy), func(t *testing.T) {
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				var releases atomic.Int32
				l := fixtureLifetime(t, parent, func() error { releases.Add(1); return nil })
				if live {
					beginLifetime(t, l)
					if l.finish(nil) != nil {
						t.Fatal("live fixture rejected")
					}
				}
				if busy {
					ctx := beginLifetime(t, l)
					cancel()
					awaitLifetime(t, ctx.Done())
					if releases.Load() != 0 {
						t.Error("cancel released active operation resources")
					}
					if l.finish(nil) != errIdentityLifetime {
						t.Fatal("caller cancellation permitted completion")
					}
				} else {
					cancel()
					// No subsequent method call is needed to start cleanup.
					awaitLifetime(t, l.state.done)
				}
				if l.close() != nil || releases.Load() != 1 {
					t.Fatal("caller cancellation cleanup did not synchronize")
				}
				requireLifetimeTerminal(t, l, identityClosed)
			})
		}
	}
}

func TestIdentityLifetimeSynchronizesRunningHook(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	l := fixtureLifetime(t, parent, func() error { close(entered); <-release; return nil })
	cancel()
	awaitLifetime(t, entered)
	if !l.state.mu.TryLock() {
		t.Error("cleanup holds the short state mutex")
	} else {
		l.state.mu.Unlock()
	}
	result := make(chan error, 1)
	go func() { result <- l.close() }()
	select {
	case <-result:
		t.Error("close reported completion during active cleanup")
	default:
	}
	close(release)
	if <-result != nil {
		t.Fatal("running hook cleanup failed")
	}
	requireLifetimeTerminal(t, l, identityClosed)
}

func TestIdentityLifetimeFailureAndStickyShutdown(t *testing.T) {
	for _, mode := range []string{"construction", "release", "helper-uncertain", "wrapped-helper-uncertain", "source-uncertain"} {
		t.Run(mode, func(t *testing.T) {
			var releases atomic.Int32
			l := fixtureLifetime(t, context.Background(), func() error {
				releases.Add(1)
				if mode == "release" {
					return errors.New("synthetic private close diagnostic")
				}
				return nil
			})
			beginLifetime(t, l)
			failure, expected, wantReleases := errIdentityLifetime, errIdentityLifetime, int32(1)
			switch mode {
			case "release":
				expected = errIdentityLifetimeShutdown
			case "helper-uncertain":
				failure, expected, wantReleases = errHelperShutdown, errIdentityLifetimeShutdown, 0
			case "wrapped-helper-uncertain":
				failure, expected, wantReleases = fmt.Errorf("synthetic private child diagnostic: %w", errHelperShutdown), errIdentityLifetimeShutdown, 0
			case "source-uncertain":
				failure, expected, wantReleases = errIdentityLifetimeShutdown, errIdentityLifetimeShutdown, 0
			}
			if l.finish(failure) != expected {
				t.Fatal("construction/cleanup outcome misclassified")
			}
			closeError, phase := error(nil), identityClosed
			if expected == errIdentityLifetimeShutdown {
				closeError, phase = errIdentityLifetimeShutdown, identityShutdown
			}
			copied := *l
			var wg sync.WaitGroup
			for index := 0; index < 16; index++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if copied.close() != closeError {
						t.Error("copied close forgot terminal outcome")
					}
				}()
			}
			wg.Wait()
			if releases.Load() != wantReleases {
				t.Fatal("wrong release count after terminal failure")
			}
			if ctx, err := l.begin(); ctx != nil || (phase == identityShutdown && err != errIdentityLifetimeShutdown) || (phase == identityClosed && err != errIdentityLifetime) {
				t.Fatal("terminal operation outcome changed")
			}
			requireLifetimeTerminal(t, l, phase)
		})
	}
}

func TestIdentityLifetimeConcurrentTermination(t *testing.T) {
	for index := 0; index < 100; index++ {
		parent, cancel := context.WithCancel(context.Background())
		defer cancel()
		var releases atomic.Int32
		l := fixtureLifetime(t, parent, func() error { releases.Add(1); return nil })
		ctx := beginLifetime(t, l)
		var wg sync.WaitGroup
		for count := 0; count < 8; count++ {
			wg.Add(1)
			copied := *l
			go func() {
				defer wg.Done()
				cancel()
				if copied.close() != nil {
					t.Error("concurrent confirmed close failed")
				}
			}()
		}
		awaitLifetime(t, ctx.Done())
		if l.finish(nil) != errIdentityLifetime {
			t.Fatal("concurrent terminal completion admitted")
		}
		wg.Wait()
		if releases.Load() != 1 {
			t.Fatal("concurrent termination duplicated cleanup")
		}
		requireLifetimeTerminal(t, l, identityClosed)
	}
}

func TestIdentityLifetimeHelperBudgetSeparation(t *testing.T) {
	e, commands, _ := helperFixture(t, "positive")
	var childContext context.Context
	makeCommand := e.command
	e.command = func(ctx context.Context, args []string) *exec.Cmd {
		childContext = ctx
		return makeCommand(ctx, args)
	}
	l := fixtureLifetime(t, context.Background(), func() error { assertHelperReaped(t, *commands); return nil })
	ctx := beginLifetime(t, l)
	p := fixturePlan(t)
	o, err := e.observe(ctx, p)
	if err != nil || p.CheckObservations(o) != nil || len(*commands) != 18 || e.pending != nil {
		t.Error("positive helper fixture failed")
	}
	if childContext == nil || childContext.Err() == nil || ctx.Err() != nil {
		t.Error("helper completion canceled the caller lifetime")
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		t.Error("helper budget became the successful lifetime deadline")
	}
	if l.finish(err) != nil {
		t.Fatal("confirmed helper success rejected")
	}
	beginLifetime(t, l)
	if l.finish(nil) != nil || l.close() != nil {
		t.Fatal("successful lifetime did not survive helper cleanup")
	}
	requireLifetimeTerminal(t, l, identityClosed)
}

func TestIdentityLifetimeCancelsRealChildBeforeRelease(t *testing.T) {
	e, commands, _ := helperFixture(t, "sleep-ready")
	ready := t.TempDir() + "/synthetic-child-ready"
	makeCommand := e.command
	e.command = func(ctx context.Context, args []string) *exec.Cmd {
		cmd := makeCommand(ctx, args)
		cmd.Args = append(cmd.Args, ready)
		return cmd
	}
	var releases atomic.Int32
	l := fixtureLifetime(t, context.Background(), func() error {
		assertHelperReaped(t, *commands)
		if e.pending != nil {
			t.Error("release precedes helper completion")
		}
		releases.Add(1)
		return nil
	})
	ctx := beginLifetime(t, l)
	p := fixturePlan(t)
	result := make(chan error, 1)
	go func() { o, err := e.observe(ctx, p); assertEmptyHelperResult(t, o); result <- l.finish(err) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if b, err := os.ReadFile(ready); err == nil && string(b) == "ready\n" { // #nosec G304 -- private synthetic readiness fixture only.
			break
		}
		if time.Now().After(deadline) {
			_ = l.close()
			t.Fatal("real child never reached its cancellation barrier")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if l.close() != nil || <-result != errIdentityLifetime || releases.Load() != 1 || len(*commands) != 1 {
		t.Fatal("canceled child/release ordering failed")
	}
	requireLifetimeTerminal(t, l, identityClosed)
}

func TestIdentityLifetimeRetainsUnconfirmedHelper(t *testing.T) {
	e, commands, _ := helperFixture(t, "sleep")
	makeCommand := e.command
	allowKill := make(chan struct{})
	var killOnce sync.Once
	defer killOnce.Do(func() { close(allowKill) })
	e.command = func(ctx context.Context, args []string) *exec.Cmd {
		cmd := makeCommand(ctx, args)
		cmd.Cancel = func() error { <-allowKill; return cmd.Process.Kill() }
		return cmd
	}
	var releases atomic.Int32
	l := fixtureLifetime(t, context.Background(), func() error { releases.Add(1); return nil })
	ctx := beginLifetime(t, l)
	o, err := e.observeWithin(ctx, fixturePlan(t), 600*time.Millisecond)
	assertEmptyHelperResult(t, o)
	if err != errHelperShutdown || e.pending == nil {
		t.Error("unknown helper cleanup fixture failed")
	}
	if l.finish(err) != errIdentityLifetimeShutdown || l.close() != errIdentityLifetimeShutdown || releases.Load() != 0 {
		t.Fatal("unconfirmed helper released resources")
	}
	killOnce.Do(func() { close(allowKill) })
	select {
	case <-e.pending:
	case <-time.After(2 * time.Second):
		t.Fatal("late helper worker did not finish")
	}
	assertHelperReaped(t, *commands)
	if l.close() != errIdentityLifetimeShutdown || releases.Load() != 0 {
		t.Fatal("late child exit repaired shutdown-required state")
	}
	requireLifetimeTerminal(t, l, identityShutdown)
}
