// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Every worker uses actual credentials, retained sources and all eighteen
// installed helpers. Only the existing private hook pauses final completion;
// fixed product constructors never supply a hook or return a validity token.
func TestNativeIdentityOwnerCompletion(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native completion fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for _, phase := range []string{"construct", "retained"} {
				t.Run(phase, func(t *testing.T) {
					for _, mode := range []string{"cancel", "close", "cancel-close", "overlap", "complete-first"} {
						t.Run(mode, func(t *testing.T) {
							ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
							defer cancel()
							cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerCompletionChild$", "--", "--aervium-owner-completion", role.name, phase, mode) // #nosec G204 -- current disposable test binary only.
							cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
							cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
							out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
							cmd.Stdout, cmd.Stderr = out, diagnostic
							if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
								t.Fatal("native completion fixture failed")
							}
							assertHelperReaped(t, []*exec.Cmd{cmd})
						})
					}
				})
			}
		})
	}
}

func TestNativeIdentityOwnerCompletionChild(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "--aervium-owner-completion" {
		t.Skip("disposable native completion child only")
	}
	roleName, phase, mode := os.Args[len(os.Args)-3], os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	role := identityWriter
	if roleName == "migrator" {
		role = identityMigrator
	} else if roleName != "writer" {
		t.Fatal("unknown native completion role")
	}
	if !slices.Contains([]string{"construct", "retained"}, phase) || !slices.Contains([]string{"cancel", "close", "cancel-close", "overlap", "complete-first"}, mode) {
		t.Fatal("unknown native completion case")
	}
	nativeOwnerCompletionAttempt(t, role, phase, mode)
	// Every operation/closer/hook is joined before this kernel cleanup boundary.
	syscall.Exit(0)
}

type nativeCompletionResult struct {
	owner *identityOwner
	err   error
}

func nativeCompletionReceive(t *testing.T, results <-chan nativeCompletionResult) nativeCompletionResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("native completion operation did not finish")
		return nativeCompletionResult{}
	}
}

func nativeCompletionClosers(t *testing.T, owner identityOwner, count int) (<-chan error, <-chan struct{}) {
	t.Helper()
	results, started, done := make(chan error, count), make(chan struct{}, count), make(chan struct{})
	var workers sync.WaitGroup
	for j := 0; j < count; j++ {
		workers.Add(1)
		copied := owner
		go func() {
			defer workers.Done()
			started <- struct{}{}
			results <- copied.close()
		}()
	}
	for j := 0; j < count; j++ {
		awaitLifetime(t, started)
	}
	go func() { workers.Wait(); close(done) }()
	return results, done
}

func nativeCompletionInvalidating(t *testing.T, lifetime *identityLifetime) {
	t.Helper()
	awaitLifetime(t, lifetime.state.ctx.Done())
	limit := time.Now().Add(3 * time.Second)
	for time.Now().Before(limit) {
		lifetime.state.mu.Lock()
		phase := lifetime.state.phase
		lifetime.state.mu.Unlock()
		if phase == identityInvalidating {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("native termination did not mark state before operation completion")
}

func nativeOwnerCompletionAttempt(t *testing.T, role identityRole, phase, mode string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, allowFinish := make(chan *identityOwnerState, 1), make(chan struct{})
	results := make(chan nativeCompletionResult, 1)
	var commands []*exec.Cmd
	var fds []int
	var original []syscall.Stat_t
	var guards, finishes, releases atomic.Int32
	var releaseAfterWait atomic.Bool
	targetFinish, heldGuards := int32(1), int32(38)
	if phase == "retained" {
		targetFinish, heldGuards = 2, 39
	}
	hook := func(s *identityOwnerState, point string) {
		if point == "after-source" {
			for _, chain := range s.sources.state.chains {
				for _, node := range chain.nodes {
					var st syscall.Stat_t
					if syscall.Fstat(node.fd, &st) != nil {
						t.Fatal("native completion original FD identity missing")
					}
					fds, original = append(fds, node.fd), append(original, st)
				}
			}
			s.lifetime.state.mu.Lock()
			actual := s.lifetime.state.release
			s.lifetime.state.release = func() error {
				releases.Add(1)
				confirmed := len(commands) == 18 && s.executor.pending == nil && s.lifetime.state.ctx.Err() != nil
				for _, cmd := range commands {
					confirmed = confirmed && cmd.Process != nil && cmd.ProcessState != nil && cmd.ProcessState.Success()
				}
				releaseAfterWait.Store(confirmed)
				return actual()
			}
			s.lifetime.state.mu.Unlock()
		}
		if point == "before-observe" {
			s.executor.command = func(child context.Context, args []string) *exec.Cmd {
				cmd := getentCommand(child, args)
				commands = append(commands, cmd)
				return cmd
			}
		}
		if point == "before-guard" {
			guards.Add(1)
		}
		if point == "before-finish" && finishes.Add(1) == targetFinish {
			entered <- s
			<-allowFinish
		}
	}
	var admitted *identityOwner
	if phase == "construct" {
		go func() {
			o, err := admitIdentityOwner(ctx, nativeObservationConfig(t), role, hook)
			results <- nativeCompletionResult{o, err}
		}()
	} else {
		var err error
		admitted, err = admitIdentityOwner(ctx, nativeObservationConfig(t), role, hook)
		if admitted == nil || err != nil {
			t.Fatal("native retained completion initial admission failed")
		}
		copied := *admitted
		go func() { results <- nativeCompletionResult{admitted, copied.revalidate()} }()
	}
	var state *identityOwnerState
	select {
	case state = <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("native completion barrier was not reached")
	}
	owner := identityOwner{state: state} // Fixture-only unpublished copy.
	assertHelperReaped(t, commands)
	if len(commands) != 18 || guards.Load() != heldGuards || finishes.Load() != targetFinish || state.executor.pending != nil || state.executor.unusable || len(fds) == 0 || ctx.Err() != nil || state.lifetime.state.ctx.Err() != nil || releases.Load() != 0 {
		t.Fatal("native completion barrier lacks successful installed sequence")
	}
	for _, cmd := range commands {
		if !cmd.ProcessState.Success() {
			t.Fatal("native completion prefix was not successful")
		}
	}
	held := func() {
		if state.lifetime.state.operation.TryLock() {
			state.lifetime.state.operation.Unlock()
			t.Fatal("native completion barrier lost operation serialization")
		}
		if releases.Load() != 0 {
			t.Fatal("native completion released before operation finish")
		}
		for j, fd := range fds {
			var st syscall.Stat_t
			flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
			if errno != 0 || flags&syscall.FD_CLOEXEC == 0 || syscall.Fstat(fd, &st) != nil || !sameStat(original[j], st) {
				t.Fatal("native completion lost original held FD identity")
			}
		}
	}
	held()
	if owner.revalidate() != errIdentityOwner || guards.Load() != heldGuards || len(commands) != 18 || releases.Load() != 0 || state.lifetime.state.ctx.Err() != nil {
		t.Fatal("overlapping native operation affected active completion")
	}
	var closeResults <-chan error
	var closersDone <-chan struct{}
	closerCount := 0
	if mode == "close" || mode == "cancel-close" {
		closerCount = 1
		if mode == "cancel-close" {
			closerCount = 8
		}
		closeResults, closersDone = nativeCompletionClosers(t, owner, closerCount)
	}
	if mode == "cancel" || mode == "cancel-close" {
		cancel()
	}
	earlierTermination := mode == "cancel" || mode == "close" || mode == "cancel-close"
	if earlierTermination {
		nativeCompletionInvalidating(t, state.lifetime)
		held()
		if owner.revalidate() != errIdentityOwner || guards.Load() != heldGuards || len(commands) != 18 {
			t.Fatal("terminal overlap resumed native guard or helper")
		}
		select {
		case <-state.lifetime.state.done:
			t.Fatal("native cleanup completed before active operation")
		case <-closeResults:
			t.Fatal("native close completed before active operation")
		default:
		}
	}
	close(allowFinish)
	result := nativeCompletionReceive(t, results)
	if earlierTermination {
		if result.err != errIdentityOwner || (phase == "construct" && result.owner != nil) {
			t.Fatal("earlier termination permitted native completion result")
		}
	} else {
		if result.owner == nil || result.err != nil || ctx.Err() != nil || state.lifetime.state.ctx.Err() != nil || releases.Load() != 0 {
			t.Fatal("harmless overlap or completion-first lost live result")
		}
		state.lifetime.state.mu.Lock()
		live := state.lifetime.state.phase == identityLive
		state.lifetime.state.mu.Unlock()
		if !live || owner.revalidate() != nil || guards.Load() != heldGuards+1 || len(commands) != 18 {
			t.Fatal("successful completion failed fresh copied revalidation")
		}
		if mode == "complete-first" {
			closerCount = 8
			closeResults, closersDone = nativeCompletionClosers(t, owner, closerCount)
			cancel()
		} else if owner.close() != nil {
			t.Fatal("successful overlapping owner failed explicit close")
		}
	}
	for j := 0; j < closerCount; j++ {
		select {
		case closeErr := <-closeResults:
			if closeErr != nil {
				t.Fatal("native copied closer lost ordinary cleanup")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("native copied closer did not finish")
		}
	}
	if closersDone != nil {
		awaitLifetime(t, closersDone)
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	if releases.Load() != 1 || !releaseAfterWait.Load() || state.executor.pending != nil || !state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil || identityShutdownPending() {
		t.Fatal("native completion lost single confirmed source release")
	}
	if mode == "close" || mode == "overlap" {
		if ctx.Err() != nil {
			t.Fatal("explicit native close canceled original caller")
		}
	} else if ctx.Err() != context.Canceled {
		t.Fatal("native caller cancellation was not preserved")
	}
	beforeRetry := guards.Load()
	copiedSources := *state.sources
	if owner.revalidate() != errIdentityOwner || owner.close() != nil || owner.close() != nil || copiedSources.Revalidate() == nil || state.lifetime.close() != nil {
		t.Fatal("terminal native completion copy resumed or released twice")
	}
	if inventory, inventoryErr := copiedSources.Inventory(); inventory != nil || inventoryErr == nil {
		t.Fatal("terminal native completion source returned inventory")
	}
	if _, beginErr := state.lifetime.begin(); beginErr != errIdentityLifetime {
		t.Fatal("terminal native completion permitted owner begin")
	}
	retried, retryErr := state.executor.observe(context.Background(), state.plan)
	if retryErr != errHelper || guards.Load() != beforeRetry+1 || len(commands) != 18 || !state.executor.unusable || releases.Load() != 1 {
		t.Fatal("terminal native executor bypassed canceled owner guard")
	}
	assertEmptyHelperResult(t, retried)
	retried, retryErr = state.executor.observe(context.Background(), state.plan)
	if retryErr != errHelper || guards.Load() != beforeRetry+1 || len(commands) != 18 || releases.Load() != 1 {
		t.Fatal("unusable native completion executor resumed")
	}
	assertEmptyHelperResult(t, retried)
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("native completion leaked source descriptor")
		}
	}
}
