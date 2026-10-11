// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// The external disposable fixture alone installs/restores accounts/registries.
// Tests run actual non-root kernel capture, fixed retained sources and getent.
func TestNativeIdentityOwner(t *testing.T) {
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
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		for _, mode := range []string{"positive", "cancel", "source", "groups", "root", "close-failure", "late-cancel", "uncertain-child"} {
			t.Run(role.name+"/"+mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerChild$", "--", "--aervium-native-owner", role.name, mode) // #nosec G204 -- current disposable test binary only.
				cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
				if mode != "root" {
					groups := []uint32{role.gid, 41301, 41302}
					if mode == "groups" {
						groups = []uint32{role.gid, 41302}
					}
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: groups}}
				}
				out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
				cmd.Stdout, cmd.Stderr = out, diagnostic
				if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
					t.Fatal("native owner fixture failed")
				}
				assertHelperReaped(t, []*exec.Cmd{cmd})
			})
		}
	}
}

func TestNativeIdentityOwnerChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-native-owner" {
		t.Skip("disposable native owner child only")
	}
	role, mode := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	c, err := durableconfig.Parse([]byte(strings.NewReplacer(
		"\"writer_uid\":101", "\"writer_uid\":41001", "\"migrator_uid\":102", "\"migrator_uid\":41002", "\"postgres_uid\":103", "\"postgres_uid\":41003", "\"operator_gid\":301", "\"operator_gid\":41301", "\"socket_gid\":302", "\"socket_gid\":41302",
	).Replace(fixtureConfig)))
	if err != nil {
		t.Fatal("native owner config invalid")
	}
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	} else if role != "writer" {
		t.Fatal("unknown owner role")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var state *identityOwnerState
	var commands []*exec.Cmd
	guards := 0
	var killGate chan struct{}
	if mode == "uncertain-child" {
		killGate = make(chan struct{})
	}
	o, err := admitIdentityOwner(ctx, c, r, func(s *identityOwnerState, point string) {
		state = s
		if point == "before-source" && mode == "cancel" {
			cancel()
		}
		if point == "before-observe" {
			if mode == "uncertain-child" {
				fixture, _, _ := helperFixture(t, "sleep-long")
				s.executor.command = func(child context.Context, args []string) *exec.Cmd {
					cmd := fixture.command(child, args)
					cmd.Cancel = func() error { <-killGate; return cmd.Process.Kill() }
					commands = append(commands, cmd)
					return cmd
				}
			} else {
				s.executor.command = func(child context.Context, args []string) *exec.Cmd {
					cmd := getentCommand(child, args)
					commands = append(commands, cmd)
					return cmd
				}
			}
		}
		if point == "before-guard" {
			guards++
		}
		if point == "after-observe" && mode == "late-cancel" {
			cancel()
		}
	})
	if mode == "root" {
		if o != nil || err != errIdentityOwner || state != nil || len(commands) != 0 {
			t.Fatal("root admitted native resources")
		}
		syscall.Exit(0)
	}
	if state == nil {
		t.Fatal("native owner state missing")
	}
	if mode == "cancel" || mode == "groups" || mode == "late-cancel" {
		wantChildren := 0
		if mode == "late-cancel" {
			wantChildren = 18
		}
		if o != nil || err != errIdentityOwner || len(commands) != wantChildren || state.lifetime.close() != nil {
			t.Fatal("rejected construction admitted partial owner")
		}
		if state.sources != nil && (!state.sources.state.closed || state.sources.state.active) {
			t.Fatal("failed construction retained usable sources")
		}
		assertHelperReaped(t, commands)
		requireLifetimeTerminal(t, state.lifetime, identityClosed)
		syscall.Exit(0)
	}
	if mode == "uncertain-child" {
		if o != nil || err != errIdentityLifetimeShutdown || len(commands) != 1 || state.executor.pending == nil || state.sources.state.closed {
			t.Fatal("uncertain child released native sources")
		}
		identityShutdownRoots.Lock()
		_, held := identityShutdownRoots.held[state.lifetime.state]
		identityShutdownRoots.Unlock()
		if !held {
			t.Fatal("unpublished native owner lost process retention")
		}
		close(killGate)
		select {
		case <-state.executor.pending:
		case <-time.After(3 * time.Second):
			t.Fatal("uncertain fixture child did not drain")
		}
		assertHelperReaped(t, commands)
		if state.lifetime.close() != errIdentityLifetimeShutdown || state.sources.state.closed {
			t.Fatal("late child exit repaired owner")
		}
		if next, err := newWriterIdentityOwner(context.Background(), c); next != nil || err != errIdentityLifetimeShutdown {
			t.Fatal("shutdown process admitted new owner")
		}
		// Confirmed fixture-only drain permits teardown of disposable held FDs;
		// production has no such recovery, retry or retention-reset path.
		if state.sources.Close() != nil {
			t.Fatal("fixture-only source teardown failed")
		}
		syscall.Exit(0)
	}
	if o == nil || err != nil || len(commands) != 18 || guards != 38 {
		t.Fatal("actual native owner admission failed")
	}
	assertHelperReaped(t, commands)
	for _, value := range []any{o, *o} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(format, value) != "[native identity owner redacted]" {
				t.Fatal("owner exposed private state")
			}
		}
	}
	copied := *o
	if copied.revalidate() != nil || guards != 39 || len(commands) != 18 {
		t.Fatal("retained native revalidation failed")
	}
	if mode == "source" || mode == "close-failure" {
		chain := &state.sources.state.chains[0]
		if chain.file.Close() != nil {
			t.Fatal("native source fault failed")
		}
		if mode == "source" && copied.revalidate() != errIdentityLifetimeShutdown {
			t.Fatal("source invalidation hid release failure")
		}
		if copied.close() != errIdentityLifetimeShutdown || o.close() != errIdentityLifetimeShutdown || o.revalidate() != errIdentityLifetimeShutdown {
			t.Fatal("native cleanup uncertainty lost")
		}
	} else {
		cancel()
		requireLifetimeTerminal(t, state.lifetime, identityClosed)
		if copied.revalidate() != errIdentityOwner || copied.close() != nil || o.close() != nil {
			t.Fatal("canceled owner resumed")
		}
	}
	syscall.Exit(0)
}
