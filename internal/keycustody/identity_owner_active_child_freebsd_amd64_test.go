// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// One synthetic, readiness-announcing sleeper replaces the selected helper.
// Installed getent executes the prefix; actual kernel/source custody remains
// composed by the private owner. No host registries or product seams change.
func TestNativeIdentityOwnerActiveChild(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native active-child fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for slot := 0; slot < 18; slot++ {
				for _, mode := range []string{"cancel", "deadline"} {
					t.Run(fmt.Sprintf("slot-%02d/%s", slot, mode), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer cancel()
						cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerActiveChildWorker$", "--", "--aervium-owner-active-child", role.name, strconv.Itoa(slot), mode) // #nosec G204 -- current disposable test binary only.
						cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
						cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
						out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
						cmd.Stdout, cmd.Stderr = out, diagnostic
						if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
							t.Fatal("native active-child fixture failed")
						}
						assertHelperReaped(t, []*exec.Cmd{cmd})
					})
				}
			}
		})
	}
}

func TestNativeIdentityOwnerActiveChildSleeper(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-owner-active-sleeper" {
		t.Skip("disposable native active-child sleeper only")
	}
	role, ready := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	uid, gid := uint32(41001), uint32(41201)
	if role == "migrator" {
		uid, gid = 41002, 41202
	} else if role != "writer" {
		t.Fatal("unknown active-child sleeper role")
	}
	current, err := localidentity.CaptureCredentials()
	if err != nil || current.Tainted || current.RealUID != uid || current.EffectiveUID != uid || current.SavedUID != uid || current.RealGID != gid || current.EffectiveGID != gid || current.SavedGID != gid || !slices.Equal(current.Groups, []uint32{gid, 41301, 41302}) {
		t.Fatal("active-child sleeper did not inherit fixed native credentials")
	}
	if filepath.Dir(filepath.Dir(ready)) != "/tmp" || !strings.HasPrefix(filepath.Base(filepath.Dir(ready)), "aervium-owner-active-child-") || filepath.Base(ready) != "ready" {
		t.Fatal("active-child readiness path outside private fixture")
	}
	if os.WriteFile(ready, []byte(strconv.Itoa(os.Getpid())), 0600) != nil { // #nosec G306 G703 -- private synthetic PID/readiness fixture only.
		t.Fatal("active-child readiness publication failed")
	}
	time.Sleep(10 * time.Second)
	syscall.Exit(111) // A normal exit cannot satisfy the killed-child assertion.
}

func TestNativeIdentityOwnerActiveChildWorker(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "--aervium-owner-active-child" {
		t.Skip("disposable native active-child worker only")
	}
	role, mode := os.Args[len(os.Args)-3], os.Args[len(os.Args)-1]
	slot, err := strconv.Atoi(os.Args[len(os.Args)-2])
	if err != nil || slot < 0 || slot >= 18 || !slices.Contains([]string{"cancel", "deadline"}, mode) {
		t.Fatal("unknown active-child fixture point")
	}
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	} else if role != "writer" {
		t.Fatal("unknown active-child role")
	}
	nativeOwnerActiveChildAttempt(t, r, role, slot, mode)
	// Attempt returns only after the readiness watcher, lifetime hook and every
	// helper have completed and its explicit private-path defers have run.
	syscall.Exit(0)
}

func nativeOwnerActiveChildAttempt(t *testing.T, role identityRole, roleName string, slot int, mode string) {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "aervium-owner-active-child-")
	if err != nil {
		t.Fatal("active-child private directory unavailable")
	}
	ready := filepath.Join(directory, "ready")
	defer func() {
		if os.Remove(ready) != nil || os.Remove(directory) != nil {
			t.Fatal("active-child readiness path cleanup failed")
		}
	}()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("active-child sleeper binary missing")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var callerDeadline time.Time
	if mode == "deadline" {
		callerDeadline = time.Now().Add(3 * time.Second)
		var expire context.CancelFunc
		ctx, expire = context.WithDeadline(ctx, callerDeadline)
		defer expire()
	}
	watcherDone := make(chan bool, 1)
	go func() {
		limit := time.Now().Add(4 * time.Second)
		for time.Now().Before(limit) {
			if payload, readErr := os.ReadFile(ready); readErr == nil {
				pid, parseErr := strconv.Atoi(string(payload))
				if parseErr != nil || pid <= 0 {
					time.Sleep(time.Millisecond)
					continue
				}
				ok := syscall.Kill(pid, 0) == nil && ctx.Err() == nil
				if ok && mode == "cancel" {
					cancel()
				}
				watcherDone <- ok
				return
			}
			time.Sleep(time.Millisecond)
		}
		watcherDone <- false
	}()
	var state *identityOwnerState
	var commands []*exec.Cmd
	var fds []int
	var releases atomic.Int32
	var releaseAfterWait bool
	var childDeadline time.Time
	var childContext context.Context
	guards := 0
	killChecked := make(chan bool, 1)
	o, err := admitIdentityOwner(ctx, nativeObservationConfig(t), role, func(s *identityOwnerState, point string) {
		state = s
		if point == "after-source" {
			for _, chain := range s.sources.state.chains {
				for _, node := range chain.nodes {
					fds = append(fds, node.fd)
				}
			}
			s.lifetime.state.mu.Lock()
			actual := s.lifetime.state.release
			s.lifetime.state.release = func() error {
				releases.Add(1)
				releaseAfterWait = len(commands) == slot+1 && s.executor.pending == nil
				for _, cmd := range commands {
					releaseAfterWait = releaseAfterWait && cmd.Process != nil && cmd.ProcessState != nil
				}
				return actual()
			}
			s.lifetime.state.mu.Unlock()
		}
		if point == "before-observe" {
			s.executor.command = func(child context.Context, args []string) *exec.Cmd {
				cmd := getentCommand(child, args)
				if len(commands) == slot {
					childContext = child
					childDeadline, _ = child.Deadline()
					cmd = exec.CommandContext(child, binary, "-test.run=^TestNativeIdentityOwnerActiveChildSleeper$", "--", "--aervium-owner-active-sleeper", roleName, ready) // #nosec G204 -- current private native fixture binary only.
					cmd.Dir, cmd.Env = "/", []string{"LC_ALL=C"}
					cmd.Cancel = func() error {
						payload, readErr := os.ReadFile(ready)
						pid, parseErr := strconv.Atoi(string(payload))
						ok := readErr == nil && parseErr == nil && pid == cmd.Process.Pid && syscall.Kill(pid, 0) == nil && releases.Load() == 0
						for _, fd := range fds {
							flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
							ok = ok && errno == 0 && flags&syscall.FD_CLOEXEC != 0
						}
						killChecked <- ok
						return cmd.Process.Kill()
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
	if !<-watcherDone || o != nil || err != errIdentityOwner || state == nil || state.sources == nil || len(fds) == 0 || len(commands) != slot+1 || guards != 2*slot+1 {
		t.Fatal("active-child cancellation delivered authority or passed its slot")
	}
	select {
	case ok := <-killChecked:
		if !ok {
			t.Fatal("kill lacked live ready child and still-held source FDs")
		}
	default:
		t.Fatal("active child was not canceled")
	}
	assertHelperReaped(t, commands)
	for _, cmd := range commands[:slot] {
		if !cmd.ProcessState.Success() {
			t.Fatal("installed prefix failed before active-child cancellation")
		}
	}
	failed := commands[slot]
	status, ok := failed.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("active-child kill and Wait state not confirmed")
	}
	out, diagnostic := failed.Stdout.(*helperBuffer), failed.Stderr.(*helperBuffer)
	if len(out.bytes) != 0 || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || out.interrupted || diagnostic.interrupted || childContext.Err() == nil {
		t.Fatal("active-child output or pipe cleanup differed from confirmed cancellation")
	}
	if mode == "cancel" && (ctx.Err() != context.Canceled || childContext.Err() != context.Canceled) {
		t.Fatal("caller cancellation did not bound active child")
	}
	if mode == "deadline" {
		if childContext.Err() != context.DeadlineExceeded || !childDeadline.Equal(callerDeadline.Add(-helperCleanupReserve)) {
			t.Fatal("earlier caller deadline or same-budget cleanup reserve not selected")
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("original caller deadline did not complete")
		}
		if ctx.Err() != context.DeadlineExceeded {
			t.Fatal("original caller deadline was replaced by cancellation")
		}
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	if releases.Load() != 1 || !releaseAfterWait || state.executor.pending != nil || !state.executor.unusable || !state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil || identityShutdownPending() {
		t.Fatal("active-child rejection lost release ordering or ordinary cleanup")
	}
	copiedOwner, copiedSources := identityOwner{state: state}, *state.sources
	if copiedOwner.revalidate() != errIdentityOwner || copiedOwner.close() != nil || copiedOwner.close() != nil || copiedSources.Revalidate() == nil || state.lifetime.close() != nil {
		t.Fatal("terminal active-child copy resumed or repeated release failed")
	}
	if inventory, inventoryErr := copiedSources.Inventory(); inventory != nil || inventoryErr == nil {
		t.Fatal("terminal active-child source returned inventory")
	}
	if _, beginErr := state.lifetime.begin(); beginErr != errIdentityLifetime {
		t.Fatal("active-child rejection permitted owner retry")
	}
	retried, retryErr := state.executor.observe(context.Background(), state.plan)
	if retryErr != errHelper || len(commands) != slot+1 || guards != 2*slot+1 || releases.Load() != 1 {
		t.Fatal("active-child retry launched helper or released twice")
	}
	assertEmptyHelperResult(t, retried)
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("active-child rejection leaked source descriptor")
		}
	}
}
