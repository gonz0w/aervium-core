// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// The test binary substitutes for getent only through this private fixture.
// It never reads installed accounts, NSS, inherited configuration or secrets.
func helperFixture(t *testing.T, mode string) (*helperExecutor, *[]*exec.Cmd, *[][]string) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("fixture executable unavailable")
	}
	var commands []*exec.Cmd
	var queries [][]string
	e := newHelperExecutor(func() error { return nil })
	e.command = func(ctx context.Context, args []string) *exec.Cmd {
		index := len(commands)
		cmd := exec.CommandContext(ctx, binary, "-test.run=^TestHelperChild$", "--", "--aervium-helper", mode, strconv.Itoa(index)) // #nosec G204 -- current synthetic test binary only.
		cmd.Dir, cmd.Env = "/", []string{"LC_ALL=C"}
		commands = append(commands, cmd)
		queries = append(queries, append([]string(nil), args...))
		return cmd
	}
	return e, &commands, &queries
}

func assertHelperReaped(t *testing.T, commands []*exec.Cmd) {
	t.Helper()
	for _, cmd := range commands {
		if cmd.ProcessState == nil || cmd.Process == nil || cmd.Process.Signal(os.Signal(os.Kill)) == nil {
			t.Fatal("child exit/reap not confirmed")
		}
	}
}

func assertEmptyHelperResult(t *testing.T, o localidentity.Observations) {
	t.Helper()
	if o.Passwd != nil || o.Group != nil {
		t.Fatal("partial enumeration escaped")
	}
	for _, b := range append(o.Accounts[:], o.Groups[:]...) {
		if b != nil {
			t.Fatal("partial keyed observation escaped")
		}
	}
}

func TestHelperCommandProfile(t *testing.T) {
	cmd := getentCommand(context.Background(), []string{"passwd", "101"})
	if cmd.Path != "/usr/bin/getent" || !reflect.DeepEqual(cmd.Args, []string{"/usr/bin/getent", "passwd", "101"}) ||
		cmd.Dir != "/" || !reflect.DeepEqual(cmd.Env, []string{"LC_ALL=C"}) || cmd.Stdin != nil || cmd.ExtraFiles != nil || cmd.SysProcAttr != nil {
		t.Fatal("child profile differs from admitted contract")
	}
	if helperBudget != 5*time.Second || helperStderrLimit != 4096 || localidentity.MaxBytes != 1048576 {
		t.Fatal("admission bounds changed")
	}
}

func TestHelperSequence(t *testing.T) {
	e, commands, queries := helperFixture(t, "positive")
	guards := 0
	e.guard = func() error { guards++; return nil }
	p := fixturePlan(t)
	o, err := e.observe(context.Background(), p)
	if err != nil || p.CheckObservations(o) != nil || len(*commands) != 18 || guards != 37 || e.pending != nil {
		t.Fatal("complete guarded sequence rejected")
	}
	want := [][]string{{"passwd"}, {"group"}, {"passwd", "101"}, {"passwd", "writer_test"}, {"passwd", "102"}, {"passwd", "migrator_test"},
		{"passwd", "103"}, {"passwd", "postgres_test"}, {"group", "201"}, {"group", "writer_group"}, {"group", "202"}, {"group", "migrator_group"},
		{"group", "203"}, {"group", "postgres_group"}, {"group", "301"}, {"group", "operators"}, {"group", "302"}, {"group", "sockets"}}
	if !reflect.DeepEqual(*queries, want) {
		t.Fatal("wrong fixed eighteen-query order")
	}
	assertHelperReaped(t, *commands)
	// Returned bytes have no retained authority or alias into the plan.
	o.Passwd[0] = '!'
	if fixturePlan(t).CheckObservations(fixtureObservations()) != nil {
		t.Fatal("returned bytes changed inventory")
	}
}

func TestHelperFailureStopsSequence(t *testing.T) {
	for _, mode := range []string{"stderr", "stderr-exact", "stderr-over", "stdout-over", "nonzero", "signal", "truncated", "stale", "empty"} {
		t.Run(mode, func(t *testing.T) {
			e, commands, _ := helperFixture(t, mode)
			o, err := e.observe(context.Background(), fixturePlan(t))
			if err != errHelper || len(*commands) != 1 || !e.unusable || e.pending != nil {
				t.Fatal("failed child admitted or another child launched")
			}
			assertEmptyHelperResult(t, o)
			assertHelperReaped(t, *commands)
			if _, err := e.observe(context.Background(), fixturePlan(t)); err != errHelper || len(*commands) != 1 {
				t.Fatal("failed engine retried")
			}
		})
	}
	for index := range 18 {
		t.Run("slot-"+strconv.Itoa(index), func(t *testing.T) {
			e, commands, _ := helperFixture(t, "reject-"+strconv.Itoa(index))
			o, err := e.observe(context.Background(), fixturePlan(t))
			if err != errHelper || len(*commands) != index+1 {
				t.Fatal("divergent slot did not stop sequence")
			}
			assertEmptyHelperResult(t, o)
			assertHelperReaped(t, *commands)
		})
	}
}

func TestHelperGuardBarriers(t *testing.T) {
	for barrier := range 37 {
		t.Run(strconv.Itoa(barrier), func(t *testing.T) {
			e, commands, _ := helperFixture(t, "positive")
			calls := 0
			e.guard = func() error {
				calls++
				if calls-1 == barrier {
					return errors.New("private diagnostic must not escape")
				}
				return nil
			}
			o, err := e.observe(context.Background(), fixturePlan(t))
			if err != errHelper || len(*commands) != (barrier+1)/2 {
				t.Fatal("guard rejection launched extra child")
			}
			assertEmptyHelperResult(t, o)
			assertHelperReaped(t, *commands)
		})
	}
}

func TestHelperBounds(t *testing.T) {
	for _, limit := range []int{localidentity.MaxBytes, helperStderrLimit} {
		canceled := false
		b := &helperBuffer{limit: limit, cancel: func() { canceled = true }}
		if n, err := b.Write(bytes.Repeat([]byte{'x'}, limit)); n != limit || err != nil || canceled {
			t.Fatal("exact cap rejected")
		}
		if n, err := b.Write([]byte{'x'}); n != 0 || err == nil || !canceled || len(b.bytes) != limit {
			t.Fatal("over-cap write not bounded/canceled")
		}
		if n, err := b.Write(nil); n != 0 || err == nil {
			t.Fatal("failed stream resumed")
		}
	}
	// A confirmed zero-exit child with exactly 1 MiB stdout survives capture;
	// grammar validation remains a separate mandatory step in observe.
	e, commands, _ := helperFixture(t, "stdout-exact")
	b, err := e.execute(context.Background(), []string{"passwd"}, time.Now().Add(helperBudget), helperCleanupReserve)
	if err != nil || len(b) != localidentity.MaxBytes || e.pending != nil {
		t.Fatal("exact stdout capture failed")
	}
	assertHelperReaped(t, *commands)
}

func TestHelperCancellationAndSharedBudget(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline", "shared"} {
		t.Run(mode, func(t *testing.T) {
			fixtureMode := "sleep"
			if mode == "shared" {
				fixtureMode = "slow"
			}
			e, commands, _ := helperFixture(t, fixtureMode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "cancel" {
				time.AfterFunc(200*time.Millisecond, cancel)
			}
			if mode == "deadline" {
				var deadlineCancel context.CancelFunc
				ctx, deadlineCancel = context.WithTimeout(ctx, 600*time.Millisecond)
				defer deadlineCancel()
			}
			start := time.Now()
			o, err := e.observeWithin(ctx, fixturePlan(t), 900*time.Millisecond)
			if err != errHelper || time.Since(start) > 1200*time.Millisecond || len(*commands) == 0 || len(*commands) >= 18 || e.pending != nil {
				t.Fatal("cancel/shared budget/confirmed cleanup failed")
			}
			if mode == "shared" && len(*commands) < 2 {
				t.Fatal("shared budget test never advanced")
			}
			assertEmptyHelperResult(t, o)
			assertHelperReaped(t, *commands)
		})
	}
}

func TestHelperInvalidAndSpawnFailure(t *testing.T) {
	for _, mode := range []string{"nil-engine", "nil-context", "nil-plan", "zero-plan", "nil-guard", "nil-command", "nil-child", "spawn", "canceled", "expired", "invalid-budget"} {
		t.Run(mode, func(t *testing.T) {
			e, commands, _ := helperFixture(t, "positive")
			ctx := context.Background()
			p := fixturePlan(t)
			budget := helperBudget
			switch mode {
			case "nil-engine":
				e = nil
			case "nil-context":
				ctx = nil
			case "nil-plan":
				p = nil
			case "zero-plan":
				p = &localidentity.Plan{}
			case "nil-guard":
				e.guard = nil
			case "nil-command":
				e.command = nil
			case "nil-child":
				e.command = func(context.Context, []string) *exec.Cmd { return nil }
			case "spawn":
				e.command = func(ctx context.Context, _ []string) *exec.Cmd {
					return exec.CommandContext(ctx, "/aervium-nonexistent-helper-test")
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "expired":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "invalid-budget":
				budget = helperBudget + time.Nanosecond
			}
			o, err := e.observeWithin(ctx, p, budget)
			if err != errHelper || len(*commands) != 0 {
				t.Fatal("invalid/failed spawn did not reject")
			}
			assertEmptyHelperResult(t, o)
		})
	}
}

func TestHelperUnconfirmedCleanup(t *testing.T) {
	e, commands, _ := helperFixture(t, "sleep")
	makeCommand := e.command
	release := make(chan struct{})
	defer close(release)
	e.command = func(ctx context.Context, args []string) *exec.Cmd {
		cmd := makeCommand(ctx, args)
		cmd.Cancel = func() error { <-release; return cmd.Process.Kill() }
		return cmd
	}
	o, err := e.observeWithin(context.Background(), fixturePlan(t), 600*time.Millisecond)
	if err != errHelperShutdown || e.pending == nil || len(*commands) != 1 {
		t.Fatal("unconfirmed cleanup was reported as ordinary rejection")
	}
	assertEmptyHelperResult(t, o)
	if _, err := e.observe(context.Background(), fixturePlan(t)); err != errHelper || len(*commands) != 1 {
		t.Fatal("uncertain engine reused")
	}
	// Release the deterministic test-only blocked cancellation, and require the
	// original worker to finish before returning from this fault-injection test.
	release <- struct{}{}
	select {
	case <-e.pending:
	case <-time.After(2 * time.Second):
		t.Fatal("fault-injection child cleanup failed")
	}
	assertHelperReaped(t, *commands)
}

func TestHelperConcurrentSequence(t *testing.T) {
	e, commands, _ := helperFixture(t, "positive")
	entered, release := make(chan struct{}), make(chan struct{})
	e.guard = func() error { close(entered); <-release; return errHelper }
	done := make(chan error, 1)
	go func() { _, err := e.observe(context.Background(), fixturePlan(t)); done <- err }()
	<-entered
	if _, err := e.observe(context.Background(), fixturePlan(t)); err != errHelper {
		t.Fatal("concurrent engine invocation admitted")
	}
	close(release)
	if <-done != errHelper || len(*commands) != 0 {
		t.Fatal("concurrent guard cleanup failed")
	}
}

func TestHelperInheritedPipeShutdown(t *testing.T) {
	for _, mode := range []string{"held-pipe", "held-pipe-nonzero"} {
		t.Run(mode, func(t *testing.T) {
			e, commands, _ := helperFixture(t, mode)
			makeCommand := e.command
			pidPath := t.TempDir() + "/synthetic-pipe-owner.pid"
			e.command = func(ctx context.Context, args []string) *exec.Cmd {
				cmd := makeCommand(ctx, args)
				cmd.Args = append(cmd.Args, pidPath)
				return cmd
			}
			// This test-only forked pipe owner is explicitly removed by the fixture
			// owner. Product getent never receives a command/PID/path override.
			defer func() {
				b, err := os.ReadFile(pidPath) // #nosec G304 -- private synthetic PID fixture only.
				if err != nil {
					t.Fatal("pipe owner provenance missing")
				}
				pid, err := strconv.Atoi(string(b))
				if err != nil || pid <= 0 {
					t.Fatal("invalid synthetic pipe owner")
				}
				process, err := os.FindProcess(pid)
				if err != nil {
					t.Fatal("synthetic process unavailable")
				}
				_ = process.Kill()
				deadline := time.Now().Add(2 * time.Second)
				for process.Signal(syscall.Signal(0)) == nil && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if process.Signal(syscall.Signal(0)) == nil {
					t.Fatal("synthetic pipe owner remains")
				}
			}()
			o, err := e.observe(context.Background(), fixturePlan(t))
			if err != errHelperShutdown || len(*commands) != 1 || !e.unusable || e.pending != nil {
				t.Fatal("unqualified pipe owner did not require shutdown")
			}
			assertEmptyHelperResult(t, o)
			assertHelperReaped(t, *commands)
			if (mode == "held-pipe" && !(*commands)[0].ProcessState.Success()) ||
				(mode == "held-pipe-nonzero" && (*commands)[0].ProcessState.ExitCode() != 17) {
				t.Fatal("inherited-pipe fixture used the wrong child exit")
			}
			if _, err := e.observe(context.Background(), fixturePlan(t)); err != errHelper || len(*commands) != 1 {
				t.Fatal("pipe failure engine reused")
			}
		})
	}
}

func TestHelperFailedWaitShutdown(t *testing.T) {
	// Isolate SIGCHLD disposition from the parent test process. SIG_IGN makes
	// the kernel reap the synthetic helper, so Wait cannot return an exit state.
	e, commands, _ := helperFixture(t, "failed-wait-controller")
	b, err := e.execute(context.Background(), []string{"passwd"}, time.Now().Add(helperBudget), helperCleanupReserve)
	if err != nil || len(b) != 0 || len(*commands) != 1 {
		t.Fatal("actual wait-error shutdown fixture failed")
	}
	assertHelperReaped(t, *commands)
}

func TestHelperChild(t *testing.T) {
	index := -1
	for j, arg := range os.Args {
		if arg == "--aervium-helper" {
			index = j
			break
		}
	}
	if index < 0 {
		t.Skip("synthetic child fixture only")
	}
	if (len(os.Args) != index+3 && len(os.Args) != index+4) || !reflect.DeepEqual(os.Environ(), []string{"LC_ALL=C"}) {
		os.Exit(91)
	}
	wd, err := os.Getwd()
	if err != nil || wd != "/" {
		os.Exit(92)
	}
	if b, err := io.ReadAll(io.LimitReader(os.Stdin, 1)); err != nil || len(b) != 0 {
		os.Exit(93)
	}
	mode := os.Args[index+1]
	slot, err := strconv.Atoi(os.Args[index+2])
	if err != nil || slot < 0 || slot >= 18 {
		os.Exit(94)
	}
	out := observation(fixtureObservations(), slot)
	if mode == "failed-wait-controller" {
		signal.Ignore(syscall.SIGCHLD)
		e, commands, _ := helperFixture(t, "positive")
		o, err := e.observe(context.Background(), fixturePlan(t))
		if err != errHelperShutdown || len(*commands) != 1 || (*commands)[0].ProcessState != nil || e.pending != nil || !e.unusable {
			syscall.Exit(111)
		}
		assertEmptyHelperResult(t, o)
		if _, err := e.observe(context.Background(), fixturePlan(t)); err != errHelper || len(*commands) != 1 {
			syscall.Exit(112)
		}
		syscall.Exit(0)
	}
	if mode == "reject-"+strconv.Itoa(slot) {
		out = nil
	}
	switch mode {
	case "hold-pipe":
		time.Sleep(3 * time.Second)
	case "held-pipe", "held-pipe-nonzero":
		if len(os.Args) != index+4 {
			os.Exit(97)
		}
		binary, err := os.Executable()
		if err != nil {
			os.Exit(98)
		}
		cmd := exec.Command(binary, "-test.run=^TestHelperChild$", "--", "--aervium-helper", "hold-pipe", "0") // #nosec G204 -- synthetic current test binary only.
		cmd.Env, cmd.Dir = []string{"LC_ALL=C"}, "/"
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if cmd.Start() != nil {
			os.Exit(99)
		}
		if os.WriteFile(os.Args[index+3], []byte(strconv.Itoa(cmd.Process.Pid)), 0600) != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			os.Exit(100)
		} // #nosec G306 G703 -- private synthetic PID fixture only.
	case "stderr":
		_, _ = os.Stderr.Write([]byte("synthetic private diagnostic"))
	case "stderr-exact":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, helperStderrLimit))
	case "stderr-over":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, helperStderrLimit+1))
		time.Sleep(time.Second)
	case "stdout-over":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, localidentity.MaxBytes+1))
		time.Sleep(time.Second)
	case "stdout-exact":
		out = bytes.Repeat([]byte{'x'}, localidentity.MaxBytes)
	case "nonzero":
		os.Exit(17)
	case "signal":
		process, _ := os.FindProcess(os.Getpid())
		_ = process.Kill()
		os.Exit(95)
	case "truncated":
		out = out[:len(out)/2]
	case "stale":
		out = []byte(strings.ReplaceAll(string(out), ":Writer:", ":Stale:"))
	case "empty":
		out = nil
	case "sleep":
		time.Sleep(3 * time.Second)
	case "sleep-long":
		time.Sleep(10 * time.Second)
	case "sleep-ready":
		if len(os.Args) != index+4 || os.WriteFile(os.Args[index+3], []byte("ready\n"), 0600) != nil { // #nosec G306 G703 -- private synthetic readiness barrier only.
			os.Exit(101)
		}
		time.Sleep(3 * time.Second)
	case "slow":
		time.Sleep(100 * time.Millisecond)
	}
	if mode == "held-pipe-nonzero" {
		syscall.Exit(17)
	}
	if _, err := os.Stdout.Write(out); err != nil {
		os.Exit(96)
	}
	// This serial synthetic child deliberately bypasses race's one-second
	// atexit delay. Race instrumentation still covers the parent executor and
	// its concurrent bounded pipe writers; no child-race claim is made.
	syscall.Exit(0)
}
