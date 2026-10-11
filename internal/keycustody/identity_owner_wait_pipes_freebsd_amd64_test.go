// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Only isolated non-root workers change SIGCHLD or create synthetic pipe
// holders. Actual native capture, source custody and installed prefixes remain
// composed by the private owner. Shutdown roots are never reset in this matrix.
func TestNativeIdentityOwnerWaitPipes(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native wait/pipe fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for slot := 0; slot < 18; slot++ {
				for _, fault := range []string{"failed-wait", "held-pipe", "held-pipe-nonzero"} {
					t.Run(fmt.Sprintf("slot-%02d/%s", slot, fault), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer cancel()
						cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerWaitPipesChild$", "--", "--aervium-owner-wait-pipes", role.name, strconv.Itoa(slot), fault) // #nosec G204 -- current disposable test binary only.
						cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
						cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
						out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
						cmd.Stdout, cmd.Stderr = out, diagnostic
						if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
							t.Fatal("native wait/pipe uncertainty fixture failed")
						}
						assertHelperReaped(t, []*exec.Cmd{cmd})
					})
				}
			}
		})
	}
}

type nativeWaitPipeFD struct {
	fd   int
	stat syscall.Stat_t
}

func requireNativeWaitPipeFDsHeld(t *testing.T, fds []nativeWaitPipeFD) {
	t.Helper()
	for _, held := range fds {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(held.fd), syscall.F_GETFD, 0)
		var current syscall.Stat_t
		if errno != 0 || flags&syscall.FD_CLOEXEC == 0 || syscall.Fstat(held.fd, &current) != nil || !sameStat(held.stat, current) {
			t.Fatal("shutdown source descriptor released or replaced")
		}
	}
}

func TestNativeIdentityOwnerWaitPipesChild(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "--aervium-owner-wait-pipes" {
		t.Skip("disposable native wait/pipe child only")
	}
	role, fault := os.Args[len(os.Args)-3], os.Args[len(os.Args)-1]
	slot, err := strconv.Atoi(os.Args[len(os.Args)-2])
	if err != nil || slot < 0 || slot >= 18 || !slices.Contains([]string{"failed-wait", "held-pipe", "held-pipe-nonzero"}, fault) {
		t.Fatal("unknown wait/pipe fixture point")
	}
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	} else if role != "writer" {
		t.Fatal("unknown wait/pipe role")
	}
	// This call returns only integer/stat values and a release counter. No
	// owner/source/lifetime/os.File pointer survives on this worker's stack.
	fds, releases := nativeOwnerWaitPipeAttempt(t, r, slot, fault)
	runtime.GC()
	runtime.GC()
	requireNativeWaitPipeFDsHeld(t, fds)
	identityShutdownRoots.Lock()
	if len(identityShutdownRoots.held) != 1 {
		identityShutdownRoots.Unlock()
		t.Fatal("shutdown lifetime root lost after discarded owner and GC")
	}
	var retained *identityLifetimeState
	for key := range identityShutdownRoots.held {
		retained, _ = key.(*identityLifetimeState)
	}
	identityShutdownRoots.Unlock()
	if retained == nil || *releases != 0 || !identityShutdownPending() {
		t.Fatal("GC repaired uncertainty or released sources")
	}
	lifetime := identityLifetime{state: retained}
	if lifetime.close() != errIdentityLifetimeShutdown {
		t.Fatal("retained shutdown lifetime resumed after GC")
	}
	requireLifetimeTerminal(t, &lifetime, identityShutdown)
	for _, constructor := range []func(context.Context) error{
		func(ctx context.Context) error {
			o, e := newWriterIdentityOwner(ctx, nativeObservationConfig(t))
			if o != nil {
				t.Fatal("shutdown writer admitted")
			}
			return e
		},
		func(ctx context.Context) error {
			o, e := newMigratorIdentityOwner(ctx, nativeObservationConfig(t))
			if o != nil {
				t.Fatal("shutdown migrator admitted")
			}
			return e
		},
	} {
		if constructor(context.Background()) != errIdentityLifetimeShutdown {
			t.Fatal("shutdown process admitted a fresh owner after GC")
		}
	}
	if *releases != 0 {
		t.Fatal("post-GC shutdown rejection invoked source releaser")
	}
	requireNativeWaitPipeFDsHeld(t, fds)
	// Do not close sources or forget roots. Kernel process exit is the only
	// resource-release boundary in this qualification worker.
	syscall.Exit(0)
}

func nativeOwnerWaitPipeAttempt(t *testing.T, role identityRole, slot int, fault string) ([]nativeWaitPipeFD, *int) {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "aervium-owner-wait-pipes-")
	if err != nil {
		t.Fatal("private pipe PID directory unavailable")
	}
	pidPath := directory + "/holder.pid"
	defer func() {
		if e := os.Remove(pidPath); e != nil && !os.IsNotExist(e) {
			t.Fatal("private pipe PID removal failed")
		}
		if os.Remove(directory) != nil {
			t.Fatal("private pipe directory removal failed")
		}
	}()
	mode := fault
	if fault == "failed-wait" {
		mode = "positive"
	}
	fixture, syntheticCommands, _ := helperFixture(t, mode)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer signal.Reset(syscall.SIGCHLD)
	var state *identityOwnerState
	var commands []*exec.Cmd
	var fds []nativeWaitPipeFD
	releases := new(int)
	guards := 0
	o, err := admitIdentityOwner(ctx, nativeObservationConfig(t), role, func(s *identityOwnerState, point string) {
		state = s
		if point == "after-source" {
			for _, chain := range s.sources.state.chains {
				for _, node := range chain.nodes {
					fds = append(fds, nativeWaitPipeFD{node.fd, node.stat})
				}
			}
			s.lifetime.state.mu.Lock()
			release := s.lifetime.state.release
			s.lifetime.state.release = func() error { *releases++; return release() }
			s.lifetime.state.mu.Unlock()
		}
		if point == "before-observe" {
			s.executor.command = func(child context.Context, args []string) *exec.Cmd {
				cmd := getentCommand(child, args)
				if len(commands) == slot {
					cmd = fixture.command(child, args)
					if fault == "failed-wait" {
						signal.Ignore(syscall.SIGCHLD)
					} else {
						cmd.Args = append(cmd.Args, pidPath)
					}
				}
				commands = append(commands, cmd)
				return cmd
			}
		}
		if point == "before-guard" {
			guards++
		}
	})
	signal.Reset(syscall.SIGCHLD)
	if o != nil || err != errIdentityLifetimeShutdown || ctx.Err() != nil || state == nil || state.sources == nil || len(fds) == 0 || len(commands) != slot+1 || guards != 2*slot+1 || len(*syntheticCommands) != 1 || (*syntheticCommands)[0] != commands[slot] {
		t.Fatal("wait/pipe uncertainty delivered authority or wrong classification")
	}
	assertHelperReaped(t, commands[:slot])
	for _, cmd := range commands[:slot] {
		if !cmd.ProcessState.Success() {
			t.Fatal("installed prefix failed before selected uncertainty")
		}
	}
	failed := commands[slot]
	if failed.Process == nil || failed.Process.Pid <= 0 {
		t.Fatal("uncertainty fixture did not start a helper")
	}
	out, outOK := failed.Stdout.(*helperBuffer)
	diagnostic, diagnosticOK := failed.Stderr.(*helperBuffer)
	if !outOK || !diagnosticOK || out.exceeded || diagnostic.exceeded {
		t.Fatal("cap failure masqueraded as wait/pipe uncertainty")
	}
	if fault == "failed-wait" {
		if failed.ProcessState != nil || out.interrupted || diagnostic.interrupted {
			t.Fatal("missing native Wait state not confirmed")
		}
		requireNativeWaitPipeProcessGone(t, failed.Process.Pid)
	} else {
		assertHelperReaped(t, []*exec.Cmd{failed})
		if (!out.interrupted && !diagnostic.interrupted) || (fault == "held-pipe" && !failed.ProcessState.Success()) || (fault == "held-pipe-nonzero" && failed.ProcessState.ExitCode() != 17) {
			t.Fatal("inherited pipe interruption or parent exit not confirmed")
		}
		b, e := os.ReadFile(pidPath) // #nosec G304 -- private synthetic pipe-holder PID only.
		pid, parseErr := strconv.Atoi(string(b))
		if e != nil || parseErr != nil || pid <= 0 || syscall.Kill(pid, 0) != nil {
			t.Fatal("synthetic inherited pipe holder is not still alive")
		}
		// This kill/absence check belongs only to the disposable fixture. It
		// cannot repair the owner's earlier uncertainty or release its sources.
		if syscall.Kill(pid, syscall.SIGKILL) != nil {
			t.Fatal("synthetic pipe-holder removal failed")
		}
		requireNativeWaitPipeProcessGone(t, pid)
	}
	copied := identityOwner{state: state}
	for count := 0; count < 2; count++ {
		if copied.close() != errIdentityLifetimeShutdown || copied.revalidate() != errIdentityLifetimeShutdown || state.lifetime.close() != errIdentityLifetimeShutdown {
			t.Fatal("late fixture cleanup repaired shutdown copies")
		}
	}
	requireLifetimeTerminal(t, state.lifetime, identityShutdown)
	if state.executor.pending != nil || !state.executor.unusable || *releases != 0 || state.sources.state.closed || !state.sources.state.active || state.sources.state.releaseErr != nil {
		t.Fatal("shutdown owner released sources or retained executor work")
	}
	retried, retryErr := state.executor.observe(ctx, state.plan)
	if retryErr != errHelper || len(commands) != slot+1 || guards != 2*slot+1 {
		t.Fatal("shutdown executor resumed")
	}
	for j := 0; j < 18; j++ {
		if len(observation(retried, j)) != 0 {
			t.Fatal("shutdown executor retry retained partial output")
		}
	}
	identityShutdownRoots.Lock()
	_, rooted := identityShutdownRoots.held[state.lifetime.state]
	rootCount := len(identityShutdownRoots.held)
	identityShutdownRoots.Unlock()
	if !rooted || rootCount != 1 || !identityShutdownPending() {
		t.Fatal("unpublished shutdown owner lost its single strong root")
	}
	requireNativeWaitPipeFDsHeld(t, fds)
	return fds, releases
}

func requireNativeWaitPipeProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if err == syscall.ESRCH {
			return
		}
		if err != nil || !time.Now().Before(deadline) {
			t.Fatal("synthetic process absence unconfirmed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
