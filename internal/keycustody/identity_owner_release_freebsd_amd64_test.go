// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Real descriptor faults compose native source cleanup with the fixed owner.
// No hook replaces close or supplies synthetic identity/helper observations.
func TestNativeIdentityOwnerRelease(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native release fixture binary missing")
	}
	probe, err := OpenIdentitySources()
	if probe == nil || err != nil {
		t.Fatal("native release source probe failed")
	}
	counts := [5]int{3, 3, 3, 3, 4}
	for i, chain := range probe.state.chains {
		if len(chain.nodes) != counts[i] {
			t.Fatal("fixed native release descriptor count changed")
		}
	}
	if probe.Close() != nil {
		t.Fatal("native release source probe cleanup failed")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for chain, count := range counts {
				t.Run(fmt.Sprintf("chain-%d", chain), func(t *testing.T) {
					for node := 0; node < count; node++ {
						t.Run(fmt.Sprintf("node-%d", node), func(t *testing.T) {
							for _, mode := range []string{"construct", "close", "revalidate", "cancel"} {
								t.Run(mode, func(t *testing.T) {
									ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
									defer cancel()
									cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerReleaseChild$", "--", "--aervium-owner-release", role.name, strconv.Itoa(chain), strconv.Itoa(node), mode) // #nosec G204 -- current disposable test binary only.
									cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
									cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
									out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
									cmd.Stdout, cmd.Stderr = out, diagnostic
									if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
										t.Fatal("native release worker failed")
									}
									assertHelperReaped(t, []*exec.Cmd{cmd})
								})
							}
						})
					}
				})
			}
		})
	}
}

func TestNativeIdentityOwnerReleaseChild(t *testing.T) {
	if len(os.Args) < 6 || os.Args[len(os.Args)-5] != "--aervium-owner-release" {
		t.Skip("disposable native release child only")
	}
	roleName, mode := os.Args[len(os.Args)-4], os.Args[len(os.Args)-1]
	chain, chainErr := strconv.Atoi(os.Args[len(os.Args)-3])
	node, nodeErr := strconv.Atoi(os.Args[len(os.Args)-2])
	role := identityWriter
	if roleName == "migrator" {
		role = identityMigrator
	} else if roleName != "writer" {
		t.Fatal("unknown release role")
	}
	counts := [5]int{3, 3, 3, 3, 4}
	if chainErr != nil || nodeErr != nil || chain < 0 || chain >= len(counts) || node < 0 || node >= counts[chain] || !slices.Contains([]string{"construct", "close", "revalidate", "cancel"}, mode) {
		t.Fatal("unknown release case")
	}
	state, fd, releases, observedCounts := nativeOwnerReleaseAttempt(t, role, chain, node, mode)
	nativeOwnerReleaseCopies(t, state, fd, releases, observedCounts)
	// Drop the fixture's owner references. Production's strong lifetime root alone
	// must preserve shutdown and the reused FD must remain unrelated and live.
	state, observedCounts = nil, nil
	runtime.GC()
	runtime.GC()
	identityShutdownRoots.Lock()
	var held *identityLifetimeState
	for root := range identityShutdownRoots.held {
		held, _ = root.(*identityLifetimeState)
	}
	count := len(identityShutdownRoots.held)
	identityShutdownRoots.Unlock()
	if count != 1 || held == nil || held.phase != identityShutdown || releases.Load() != 1 || !identityShutdownPending() {
		t.Fatal("discarded failed owner lost its strong lifetime root")
	}
	nativeReleaseReusedFD(t, fd)
	if held.close() != errIdentityLifetimeShutdown || releases.Load() != 1 {
		t.Fatal("GC or late copied close repaired shutdown")
	}
	nativeReleaseReusedFD(t, fd)
	if syscall.Close(fd) != nil {
		t.Fatal("unrelated reused FD cleanup failed")
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
		t.Fatal("fixture reused FD leaked")
	}
	// No manual source close, global root reset or production recovery operation.
	syscall.Exit(0)
}

func nativeOwnerReleaseAttempt(t *testing.T, role identityRole, chain, node int, mode string) (*identityOwnerState, int, *atomic.Int32, func() (int, int)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var state *identityOwnerState
	var commands []*exec.Cmd
	var fds []int
	guards := 0
	releases := &atomic.Int32{}
	var releaseAfterWait atomic.Bool
	wantChildren, wantGuards := 18, 38
	if mode == "construct" {
		wantChildren, wantGuards = 0, 0
	}
	faulted := -1
	o, err := admitIdentityOwner(ctx, nativeObservationConfig(t), role, func(s *identityOwnerState, point string) {
		state = s
		if point == "after-source" {
			for _, c := range s.sources.state.chains {
				for _, n := range c.nodes {
					fds = append(fds, n.fd)
				}
			}
			s.lifetime.state.mu.Lock()
			actual := s.lifetime.state.release
			s.lifetime.state.release = func() error {
				releases.Add(1)
				confirmed := len(commands) == wantChildren && s.lifetime.state.ctx.Err() != nil && (s.executor == nil || s.executor.pending == nil)
				for _, cmd := range commands {
					confirmed = confirmed && cmd.Process != nil && cmd.ProcessState != nil && cmd.ProcessState.Success()
				}
				releaseAfterWait.Store(confirmed)
				return actual()
			}
			s.lifetime.state.mu.Unlock()
			if mode == "construct" {
				faulted = breakIdentitySourceClose(t, s.sources.state, chain, node)
			}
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
	if state == nil || state.sources == nil || len(fds) != 16 {
		t.Fatal("release fixture did not acquire all fixed sources")
	}
	if mode == "construct" {
		if o != nil || err != errIdentityLifetimeShutdown || state.plan != nil || state.executor != nil {
			t.Fatal("unpublished owner hid failed source cleanup")
		}
	} else {
		if o == nil || err != nil || guards != 38 || len(commands) != 18 || releases.Load() != 0 {
			t.Fatal("native release positive admission failed")
		}
		assertHelperReaped(t, commands)
		for _, cmd := range commands {
			if !cmd.ProcessState.Success() {
				t.Fatal("native release installed sequence failed")
			}
		}
		copied := *o
		// No FD-allocating work occurs from this real fault through first cleanup.
		faulted = breakIdentitySourceClose(t, state.sources.state, chain, node)
		switch mode {
		case "close":
			if copied.close() != errIdentityLifetimeShutdown {
				t.Fatal("native copied close lost release failure")
			}
		case "revalidate":
			wantGuards++
			if copied.revalidate() != errIdentityLifetimeShutdown {
				t.Fatal("native failed revalidation lost release failure")
			}
		case "cancel":
			cancel()
		}
	}
	requireLifetimeTerminal(t, state.lifetime, identityShutdown)
	if faulted != state.sources.state.chains[chain].nodes[node].fd || guards != wantGuards || len(commands) != wantChildren || releases.Load() != 1 || !releaseAfterWait.Load() {
		t.Fatal("native release counts or cleanup ordering wrong")
	}
	if mode == "cancel" {
		if ctx.Err() != context.Canceled {
			t.Fatal("native cancellation not preserved")
		}
	} else if ctx.Err() != nil {
		t.Fatal("native failure canceled original caller")
	}
	requireIdentitySourcesReleased(t, state.sources.state)
	assertHelperReaped(t, commands)
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("native release skipped another descriptor")
		}
	}
	identityShutdownRoots.Lock()
	_, rooted := identityShutdownRoots.held[state.lifetime.state]
	count := len(identityShutdownRoots.held)
	identityShutdownRoots.Unlock()
	if !rooted || count != 1 {
		t.Fatal("failed native owner did not retain exactly one lifetime root")
	}
	// Only AFTER cleanup is confirmed do we reuse the failed numeric slot.
	fd, openErr := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if openErr != nil {
		t.Fatal("native release reuse open failed")
	}
	if fd != faulted {
		if syscall.Dup2(fd, faulted) != nil || syscall.Close(fd) != nil {
			t.Fatal("native release exact slot reuse failed")
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(faulted), syscall.F_SETFD, syscall.FD_CLOEXEC); errno != 0 {
			t.Fatal("native release reused CLOEXEC failed")
		}
	}
	nativeReleaseReusedFD(t, faulted)
	return state, faulted, releases, func() (int, int) { return guards, len(commands) }
}

func nativeReleaseReusedFD(t *testing.T, fd int) {
	t.Helper()
	var st, root syscall.Stat_t
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC == 0 || syscall.Fstat(fd, &st) != nil || syscall.Stat("/", &root) != nil || st.Dev != root.Dev || st.Ino != root.Ino || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		t.Fatal("stale native custody damaged unrelated reused descriptor")
	}
}

func nativeOwnerReleaseCopies(t *testing.T, state *identityOwnerState, fd int, releases *atomic.Int32, counts func() (int, int)) {
	t.Helper()
	owner := identityOwner{state: state}
	sources := *state.sources
	var workers sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		copied := owner
		workers.Add(1)
		go func() { defer workers.Done(); results <- copied.close() }()
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	awaitLifetime(t, done)
	for i := 0; i < 8; i++ {
		if <-results != errIdentityLifetimeShutdown {
			t.Fatal("copied concurrent release forgot shutdown")
		}
	}
	for i := 0; i < 2; i++ {
		if owner.close() != errIdentityLifetimeShutdown || owner.revalidate() != errIdentityLifetimeShutdown || state.lifetime.close() != errIdentityLifetimeShutdown || sources.Close() != ErrIdentitySources || sources.Revalidate() != ErrIdentitySources {
			t.Fatal("terminal copied release repaired failure")
		}
	}
	if inventory, e := sources.Inventory(); inventory != nil || e != ErrIdentitySources {
		t.Fatal("failed owner source inventory resumed")
	}
	if digest, e := sources.HelperSHA256(); digest != [32]byte{} || e != ErrIdentitySources {
		t.Fatal("failed owner helper digest resumed")
	}
	if state.executor != nil {
		beforeGuards, beforeCommands := counts()
		for i := 0; i < 2; i++ {
			observations, e := state.executor.observe(context.Background(), state.plan)
			if e != errHelper {
				t.Fatal("failed owner executor resumed")
			}
			assertEmptyHelperResult(t, observations)
			guards, commands := counts()
			if guards != beforeGuards+1 || commands != beforeCommands || state.executor.pending != nil || !state.executor.unusable {
				t.Fatal("terminal executor retry resumed guard, helper or pending work")
			}
		}
	}
	if next, e := newWriterIdentityOwner(context.Background(), nativeObservationConfig(t)); next != nil || e != errIdentityLifetimeShutdown {
		t.Fatal("failed process admitted fresh writer")
	}
	if next, e := newMigratorIdentityOwner(context.Background(), nativeObservationConfig(t)); next != nil || e != errIdentityLifetimeShutdown {
		t.Fatal("failed process admitted fresh migrator")
	}
	if releases.Load() != 1 {
		t.Fatal("failed native owner released more than once")
	}
	nativeReleaseReusedFD(t, fd)
}
