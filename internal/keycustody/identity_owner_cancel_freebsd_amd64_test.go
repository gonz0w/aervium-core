// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// Each cancellation gets a fresh credential-isolated process. The existing
// external fixture alone edits/restores guest registries; production is fixed.
func TestNativeIdentityOwnerCancellation(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native owner fixture binary missing")
	}
	modes := []string{"before-source", "after-source", "before-observe"}
	for guard := 1; guard <= 38; guard++ {
		modes = append(modes, fmt.Sprintf("guard-%02d", guard))
	}
	modes = append(modes, "retained", "idle", "expired", "fixed")
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for _, mode := range modes {
				t.Run(mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerCancellationChild$", "--", "--aervium-owner-cancel", role.name, mode) // #nosec G204 -- current disposable test binary only.
					cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
					out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
					cmd.Stdout, cmd.Stderr = out, diagnostic
					if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
						t.Fatal("native cancellation fixture failed")
					}
					assertHelperReaped(t, []*exec.Cmd{cmd})
				})
			}
		})
	}
}

func TestNativeIdentityOwnerCancellationChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-owner-cancel" {
		t.Skip("disposable native cancellation child only")
	}
	role, mode := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	} else if role != "writer" {
		t.Fatal("unknown owner role")
	}
	c, err := durableconfig.Parse([]byte(strings.NewReplacer(
		"\"writer_uid\":101", "\"writer_uid\":41001", "\"migrator_uid\":102", "\"migrator_uid\":41002", "\"postgres_uid\":103", "\"postgres_uid\":41003", "\"operator_gid\":301", "\"operator_gid\":41301", "\"socket_gid\":302", "\"socket_gid\":41302",
	).Replace(fixtureConfig)))
	if err != nil {
		t.Fatal("native cancellation config invalid")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if mode == "expired" {
		expired, expire := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer expire()
		var stateSeen bool
		o, err := admitIdentityOwner(expired, c, r, func(*identityOwnerState, string) { stateSeen = true })
		if o != nil || err != errIdentityOwner || stateSeen || identityShutdownPending() {
			t.Fatal("expired input admitted native state")
		}
		syscall.Exit(0)
	}
	if mode == "fixed" {
		constructor := newWriterIdentityOwner
		if r == identityMigrator {
			constructor = newMigratorIdentityOwner
		}
		o, err := constructor(ctx, c)
		if o == nil || err != nil || o.state.hook != nil || o.revalidate() != nil {
			t.Fatal("fixed native constructor failed")
		}
		var fds []int
		for _, chain := range o.state.sources.state.chains {
			for _, node := range chain.nodes {
				fds = append(fds, node.fd)
			}
		}
		copied := *o
		if copied.close() != nil || o.close() != nil || o.revalidate() != errIdentityOwner || identityShutdownPending() {
			t.Fatal("fixed constructor terminal state failed")
		}
		requireLifetimeTerminal(t, o.state.lifetime, identityClosed)
		for _, fd := range fds {
			if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
				t.Fatal("fixed constructor leaked source descriptor")
			}
		}
		syscall.Exit(0)
	}
	guardTarget := 0
	if strings.HasPrefix(mode, "guard-") {
		guardTarget, err = strconv.Atoi(strings.TrimPrefix(mode, "guard-"))
		if err != nil || guardTarget < 1 || guardTarget > 38 {
			t.Fatal("unknown cancellation guard")
		}
	} else if mode == "retained" {
		guardTarget = 39
	} else if mode != "before-source" && mode != "after-source" && mode != "before-observe" && mode != "idle" {
		t.Fatal("unknown cancellation point")
	}
	var state *identityOwnerState
	var commands []*exec.Cmd
	var fds []int
	guards := 0
	o, err := admitIdentityOwner(ctx, c, r, func(s *identityOwnerState, point string) {
		state = s
		if point == "after-source" {
			for _, chain := range s.sources.state.chains {
				for _, node := range chain.nodes {
					fds = append(fds, node.fd)
				}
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
			if guards == guardTarget {
				cancel()
			}
		} else if point == mode {
			cancel()
		}
	})
	if state == nil {
		t.Fatal("cancellation state missing")
	}
	if mode == "before-source" {
		if state.sources != nil || len(fds) != 0 {
			t.Fatal("early cancellation acquired sources")
		}
	} else if state.sources == nil || len(fds) == 0 {
		t.Fatal("native retained descriptor proof missing")
	}
	wantChildren := 0
	if mode == "retained" || mode == "idle" {
		if o == nil || err != nil || guards != 38 || len(commands) != 18 {
			t.Fatal("retained cancellation initial admission failed")
		}
		copied := *o
		if mode == "idle" {
			cancel()
			// No method call is allowed to trigger idle cleanup for this proof.
			requireLifetimeTerminal(t, state.lifetime, identityClosed)
		} else if copied.revalidate() != errIdentityOwner || guards != 39 {
			t.Fatal("retained cancellation delivered authority")
		}
		if o.revalidate() != errIdentityOwner || copied.revalidate() != errIdentityOwner || copied.close() != nil || o.close() != nil {
			t.Fatal("canceled copy resumed or repeated release failed")
		}
		wantChildren = 18
	} else {
		if o != nil || err != errIdentityOwner {
			t.Fatal("canceled construction returned partial authority")
		}
		if guardTarget != 0 {
			if guards != guardTarget {
				t.Fatal("cancellation passed its guard")
			}
			wantChildren = min(18, guardTarget/2)
		} else if guards != 0 {
			t.Fatal("early cancellation reached helper guard")
		}
	}
	if ctx.Err() != context.Canceled || len(commands) != wantChildren || state.lifetime.close() != nil || state.lifetime.close() != nil || identityShutdownPending() {
		t.Fatal("cancellation started later child or lost cleanup")
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	assertHelperReaped(t, commands)
	if state.executor != nil && state.executor.pending != nil {
		t.Fatal("confirmed cancellation retained a pending child")
	}
	if state.sources != nil && (!state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil) {
		t.Fatal("cancellation retained usable sources")
	}
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("cancellation leaked source descriptor")
		}
	}
	if _, err := state.lifetime.begin(); err != errIdentityLifetime || len(commands) != wantChildren {
		t.Fatal("canceled construction permitted retry")
	}
	syscall.Exit(0)
}
