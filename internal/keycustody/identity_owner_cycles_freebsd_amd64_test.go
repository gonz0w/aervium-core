// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const nativeOwnerCycleCount = 32

func TestNativeIdentityOwnerCycles(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native cycle fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for _, mode := range []string{"close", "cancel"} {
				t.Run(mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerCyclesChild$", "--", "--aervium-owner-cycles", role.name, mode) // #nosec G204 -- current disposable test binary only.
					cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
					out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
					cmd.Stdout, cmd.Stderr = out, diagnostic
					if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
						t.Fatal("native cycle worker failed")
					}
					assertHelperReaped(t, []*exec.Cmd{cmd})
				})
			}
		})
	}
}

func TestNativeIdentityOwnerCyclesChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-owner-cycles" {
		t.Skip("disposable native cycle child only")
	}
	roleName, mode := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	role := identityWriter
	if roleName == "migrator" {
		role = identityMigrator
	} else if roleName != "writer" {
		t.Fatal("unknown native cycle role")
	}
	if !slices.Contains([]string{"close", "cancel"}, mode) {
		t.Fatal("unknown native cycle mode")
	}
	var limit syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit) != nil || limit.Cur != 64 {
		t.Fatal("native cycle worker lacks exact 64-FD limit")
	}
	// Prime persistent Go process/child-wait facilities before measuring the
	// stable FD set. This is a real warm-up owner, with the same cleanup checks.
	warm := nativeOwnerCycle(t, role, mode, nil)
	warm.cancel()
	baseline := nativeCycleOpenFDs(t)
	stale := []nativeCycleCopy{warm}
	for cycle := 0; cycle < nativeOwnerCycleCount; cycle++ {
		current := nativeOwnerCycle(t, role, mode, stale)
		stale = append(stale, current)
		if nativeCycleOpenFDs(t) != baseline {
			t.Fatal("native owner cycle accumulated an open descriptor")
		}
		if cycle%8 == 7 {
			runtime.GC()
			runtime.GC()
			if nativeCycleOpenFDs(t) != baseline || identityShutdownPending() {
				t.Fatal("native owner cycle GC changed closed lifetime resources")
			}
		}
	}
	for _, old := range stale {
		old.cancel()
		nativeCycleTerminalCopy(t, old)
	}
	runtime.GC()
	runtime.GC()
	if nativeCycleOpenFDs(t) != baseline || identityShutdownPending() {
		t.Fatal("native cycles left descriptor or shutdown resources")
	}
	// Every source FD, helper Wait, owner operation and cancellation hook is
	// already terminal; worker exit is not the source-release mechanism.
	syscall.Exit(0)
}

type nativeCycleCopy struct {
	owner    identityOwner
	sources  IdentitySources
	cancel   context.CancelFunc
	fds      []int
	releases *atomic.Int32
}

func nativeCycleOpenFDs(t *testing.T) uint64 {
	t.Helper()
	var mask uint64
	// F_GETFD inventories the bounded table without allocating another FD.
	for fd := 0; fd < 64; fd++ {
		_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		if errno == 0 {
			mask |= uint64(1) << uint(fd)
		} else if errno != syscall.EBADF {
			t.Fatal("native cycle FD inventory failed")
		}
	}
	return mask
}

func nativeCycleTerminalCopy(t *testing.T, old nativeCycleCopy) {
	t.Helper()
	if old.owner.close() != nil || old.owner.revalidate() != errIdentityOwner || old.sources.Close() != nil || old.sources.Revalidate() != ErrIdentitySources || old.releases.Load() != 1 {
		t.Fatal("stale native cycle copy resumed or released twice")
	}
	if inventory, err := old.sources.Inventory(); inventory != nil || err != ErrIdentitySources {
		t.Fatal("stale native cycle copy returned inventory")
	}
	if digest, err := old.sources.HelperSHA256(); digest != [32]byte{} || err != ErrIdentitySources {
		t.Fatal("stale native cycle copy returned helper digest")
	}
	requireLifetimeTerminal(t, old.owner.state.lifetime, identityClosed)
}

func nativeOwnerCycle(t *testing.T, role identityRole, mode string, stale []nativeCycleCopy) nativeCycleCopy {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	config := nativeObservationConfig(t)
	var state *identityOwnerState
	var commands []*exec.Cmd
	var fds []int
	var identities []syscall.Stat_t
	guards := 0
	releases := &atomic.Int32{}
	var releaseAfterWait atomic.Bool
	owner, err := admitIdentityOwner(ctx, config, role, func(s *identityOwnerState, point string) {
		state = s
		if point == "after-source" {
			for _, chain := range s.sources.state.chains {
				for _, node := range chain.nodes {
					fds = append(fds, node.fd)
					identities = append(identities, node.stat)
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
			guards++
		}
	})
	if owner == nil || err != nil || state == nil || state.sources == nil || len(fds) != 16 || guards != 38 || len(commands) != 18 || releases.Load() != 0 || identityShutdownPending() {
		t.Fatal("repeated native owner admission failed")
	}
	assertHelperReaped(t, commands)
	for _, cmd := range commands {
		if !cmd.ProcessState.Success() {
			t.Fatal("repeated native installed helper failed")
		}
	}
	held := func() {
		if ctx.Err() != nil || state.lifetime.state.ctx.Err() != nil || guards != 38 || len(commands) != 18 || releases.Load() != 0 || state.executor.pending != nil || state.executor.unusable {
			t.Fatal("stale copy changed later native lifetime")
		}
		for j, fd := range fds {
			var st syscall.Stat_t
			flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
			if errno != 0 || flags&syscall.FD_CLOEXEC == 0 || syscall.Fstat(fd, &st) != nil || !sameStat(identities[j], st) {
				t.Fatal("stale copy damaged later held descriptor identity")
			}
		}
	}
	held()
	for _, old := range stale {
		reused := false
		for _, fd := range fds {
			reused = reused || slices.Contains(old.fds, fd)
		}
		if !reused {
			t.Fatal("successive native owner did not actually reuse any old descriptor slot")
		}
		old.cancel()
		nativeCycleTerminalCopy(t, old)
		held()
	}
	copied := *owner
	if copied.revalidate() != nil || guards != 39 || len(commands) != 18 || releases.Load() != 0 || ctx.Err() != nil {
		t.Fatal("later native owner lost fresh revalidation")
	}
	if mode == "cancel" {
		cancel()
	} else if copied.close() != nil {
		t.Fatal("native cycle explicit close failed")
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	if releases.Load() != 1 || !releaseAfterWait.Load() || state.executor.pending != nil || !state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil || identityShutdownPending() {
		t.Fatal("native cycle cleanup incomplete or repeated")
	}
	if mode == "cancel" {
		if ctx.Err() != context.Canceled {
			t.Fatal("native cycle caller cancellation lost")
		}
	} else if ctx.Err() != nil {
		t.Fatal("native cycle close canceled its original caller")
	}
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("native cycle retained an owned descriptor")
		}
	}
	record := nativeCycleCopy{owner: copied, sources: *state.sources, cancel: cancel, fds: fds, releases: releases}
	nativeCycleTerminalCopy(t, record)
	return record
}
