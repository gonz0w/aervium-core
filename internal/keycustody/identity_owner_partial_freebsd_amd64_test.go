// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"fmt"
	"math/bits"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Actual descriptor exhaustion reaches the fixed source factory. No factory,
// source path, acquired source state or close implementation is substituted.
func TestNativeIdentityOwnerPartial(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native partial fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for headroom := 0; headroom < 16; headroom++ {
				t.Run(fmt.Sprintf("headroom-%d", headroom), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerPartialChild$", "--", "--aervium-owner-partial", role.name, strconv.Itoa(headroom)) // #nosec G204 -- current disposable test binary only.
					cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
					out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
					cmd.Stdout, cmd.Stderr = out, diagnostic
					workerErr := cmd.Run()
					if workerErr != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
						t.Logf("worker exit=%t diagnostic=%t output-cap=%t diagnostic-cap=%t deadline=%t", workerErr != nil, len(diagnostic.bytes) != 0, out.exceeded, diagnostic.exceeded, ctx.Err() != nil)
						for _, check := range []string{"native partial fixture lacks descriptor headroom", "native partial filler allocation failed", "native partial headroom descriptor count wrong", "native partial factory started with changed headroom", "native partial source cleanup did not precede owner finish", "failed partial source escaped to authority or helper admission", "fixed native partial source rejection wrong", "native partial owner cleanup or hook completion wrong", "native partial source left an acquired descriptor open", "unpublished native partial owner copy resumed", "native partial caller cancellation repeated cleanup", "native partial cleanup changed or leaked a filler descriptor", "native partial fixture failed to restore headroom", "fresh native admission repaired the failed unpublished copy", "native partial worker left descriptor or shutdown resources"} {
							if strings.Contains(string(out.bytes), check) {
								t.Log("fixed worker check: " + check)
							}
						}
						t.Fatal("native partial worker failed")
					}
					assertHelperReaped(t, []*exec.Cmd{cmd})
				})
			}
		})
	}
}

func TestNativeIdentityOwnerPartialChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-owner-partial" {
		t.Skip("disposable native partial child only")
	}
	roleName := os.Args[len(os.Args)-2]
	headroom, err := strconv.Atoi(os.Args[len(os.Args)-1])
	role := identityWriter
	if roleName == "migrator" {
		role = identityMigrator
	} else if roleName != "writer" {
		t.Fatal("unknown native partial role")
	}
	var limit syscall.Rlimit
	if err != nil || headroom < 0 || headroom >= 16 || syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit) != nil || limit.Cur != 64 {
		t.Fatal("native partial worker lacks bounded case or exact 64-FD limit")
	}
	// A successful real owner primes persistent Go process/child-wait facilities.
	warm := nativeOwnerCycle(t, role, "close", nil)
	warm.cancel()
	ctx, cancel := context.WithCancel(context.Background())
	config := nativeObservationConfig(t)
	baseline := nativeCycleOpenFDs(t)
	var fillers []int
	var identities []syscall.Stat_t
	// Derive allocation capacity from an actual EMFILE result. The configured
	// limit does not assert that every numeric slot is usable by this process.
	for {
		fd, openErr := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if openErr == syscall.EMFILE {
			break
		}
		var st syscall.Stat_t
		if openErr != nil || fd < 0 || fd >= 64 || len(fillers) >= 64 || syscall.Fstat(fd, &st) != nil {
			t.Fatal("native partial filler allocation failed")
		}
		fillers = append(fillers, fd)
		identities = append(identities, st)
	}
	full := nativeCycleOpenFDs(t)
	if len(fillers) < 16 || bits.OnesCount64(full) != bits.OnesCount64(baseline)+len(fillers) {
		t.Fatal("native partial fixture lacks descriptor headroom")
	}
	want := full
	for i := len(fillers) - 1; i >= len(fillers)-headroom; i-- {
		nativePartialFillerClose(t, fillers[i], identities[i])
		want &^= uint64(1) << uint(fillers[i])
	}
	fillers, identities = fillers[:len(fillers)-headroom], identities[:len(identities)-headroom]
	filled := nativeCycleOpenFDs(t)
	if filled != want || bits.OnesCount64(full)-bits.OnesCount64(filled) != headroom {
		t.Fatal("native partial headroom descriptor count wrong")
	}
	var state *identityOwnerState
	var releases atomic.Int32
	var ordered atomic.Bool
	beforeSource, beforeFinish := 0, 0
	owner, failure := admitIdentityOwner(ctx, config, role, func(s *identityOwnerState, point string) {
		state = s
		switch point {
		case "before-source":
			beforeSource++
			if nativeCycleOpenFDs(t) != filled {
				t.Fatal("native partial factory started with changed headroom")
			}
			s.lifetime.state.mu.Lock()
			actual := s.lifetime.state.release
			s.lifetime.state.release = func() error {
				releases.Add(1)
				ordered.Store(s.sources == nil && s.plan == nil && s.executor == nil && s.lifetime.state.ctx.Err() != nil && nativeCycleOpenFDs(t) == filled)
				return actual()
			}
			s.lifetime.state.mu.Unlock()
		case "before-finish":
			beforeFinish++
			// The fixed source factory's deferred partial cleanup has returned;
			// the owner has not yet finished or invoked its lifetime callback.
			if s.sources != nil || s.plan != nil || s.executor != nil || releases.Load() != 0 || ctx.Err() != nil || nativeCycleOpenFDs(t) != filled {
				t.Fatal("native partial source cleanup did not precede owner finish")
			}
		default:
			t.Fatal("failed partial source escaped to authority or helper admission")
		}
	})
	if owner != nil || failure != errIdentityOwner || state == nil || beforeSource != 1 || beforeFinish != 1 {
		t.Fatal("fixed native partial source rejection wrong")
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	if releases.Load() != 1 || !ordered.Load() || ctx.Err() != nil || identityShutdownPending() || nativeCycleOpenFDs(t) != filled {
		t.Fatal("native partial owner cleanup or hook completion wrong")
	}
	for fd := 0; fd < 64; fd++ {
		if filled&(uint64(1)<<uint(fd)) == 0 {
			if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
				t.Fatal("native partial source left an acquired descriptor open")
			}
		}
	}
	copied := identityOwner{state: state}
	for i := 0; i < 2; i++ {
		if copied.close() != nil || copied.revalidate() != errIdentityOwner || state.lifetime.close() != nil {
			t.Fatal("unpublished native partial owner copy resumed")
		}
	}
	cancel()
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	if releases.Load() != 1 || ctx.Err() != context.Canceled || nativeCycleOpenFDs(t) != filled || identityShutdownPending() {
		t.Fatal("native partial caller cancellation repeated cleanup")
	}
	for i, fd := range fillers {
		nativePartialFillerClose(t, fd, identities[i])
	}
	if nativeCycleOpenFDs(t) != baseline {
		t.Fatal("native partial fixture failed to restore headroom")
	}
	// Fresh admission may succeed only after fixture-owned headroom is restored.
	// The production owner/factory is not repaired, reset or retried internally.
	fresh := nativeOwnerCycle(t, role, "close", nil)
	fresh.cancel()
	nativeCycleTerminalCopy(t, warm)
	nativeCycleTerminalCopy(t, fresh)
	if copied.close() != nil || copied.revalidate() != errIdentityOwner || releases.Load() != 1 {
		t.Fatal("fresh native admission repaired the failed unpublished copy")
	}
	runtime.GC()
	runtime.GC()
	if nativeCycleOpenFDs(t) != baseline || identityShutdownPending() {
		t.Fatal("native partial worker left descriptor or shutdown resources")
	}
	// Every partial source and successful owner has already completed cleanup.
	syscall.Exit(0)
}

func nativePartialFillerClose(t *testing.T, fd int, original syscall.Stat_t) {
	t.Helper()
	var st syscall.Stat_t
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC == 0 || syscall.Fstat(fd, &st) != nil || !sameStat(original, st) || syscall.Close(fd) != nil {
		t.Fatal("native partial cleanup changed or leaked a filler descriptor")
	}
}
