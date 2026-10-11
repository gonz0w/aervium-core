// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Installed getent executes each valid prefix. Only the selected command is
// replaced with a private failed-start or synthetic process fixture; actual
// kernel capture and source custody still come from the composed native owner.
func TestNativeIdentityOwnerExecution(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native execution fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for slot := 0; slot < 18; slot++ {
				for _, fault := range []string{"spawn", "nonzero", "signal", "stderr", "stderr-over", "stdout-over"} {
					t.Run(fmt.Sprintf("slot-%02d/%s", slot, fault), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer cancel()
						cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerExecutionChild$", "--", "--aervium-owner-execution", role.name, strconv.Itoa(slot), fault) // #nosec G204 -- current disposable test binary only.
						cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
						cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
						out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
						cmd.Stdout, cmd.Stderr = out, diagnostic
						if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
							t.Fatal("native execution failure fixture failed")
						}
						assertHelperReaped(t, []*exec.Cmd{cmd})
					})
				}
			}
		})
	}
}

func TestNativeIdentityOwnerExecutionChild(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "--aervium-owner-execution" {
		t.Skip("disposable native execution child only")
	}
	role, fault := os.Args[len(os.Args)-3], os.Args[len(os.Args)-1]
	slot, err := strconv.Atoi(os.Args[len(os.Args)-2])
	if err != nil || slot < 0 || slot >= 18 || !slices.Contains([]string{"spawn", "nonzero", "signal", "stderr", "stderr-over", "stdout-over"}, fault) {
		t.Fatal("unknown execution fixture point")
	}
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	} else if role != "writer" {
		t.Fatal("unknown execution role")
	}
	synthetic, syntheticCommands, _ := helperFixture(t, fault)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var state *identityOwnerState
	var commands []*exec.Cmd
	var fds []int
	guards := 0
	o, err := admitIdentityOwner(ctx, nativeObservationConfig(t), r, func(s *identityOwnerState, point string) {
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
				if len(commands) == slot {
					if fault == "spawn" {
						cmd = exec.CommandContext(child, "/aervium-nonexistent-helper-test")
						cmd.Dir, cmd.Env = "/", []string{"LC_ALL=C"}
					} else {
						cmd = synthetic.command(child, args)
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
	if o != nil || err != errIdentityOwner || ctx.Err() != nil || state == nil || state.sources == nil || len(fds) == 0 || len(commands) != slot+1 || guards != 2*slot+1 {
		t.Fatal("execution failure delivered authority or passed its slot")
	}
	assertHelperReaped(t, commands[:slot])
	for _, cmd := range commands[:slot] {
		if cmd.ProcessState == nil || !cmd.ProcessState.Success() {
			t.Fatal("installed prefix failed before selected execution fault")
		}
	}
	failed := commands[slot]
	out, outOK := failed.Stdout.(*helperBuffer)
	diagnostic, diagnosticOK := failed.Stderr.(*helperBuffer)
	if !outOK || !diagnosticOK || len(out.bytes) > localidentity.MaxBytes || len(diagnostic.bytes) > helperStderrLimit || out.interrupted || diagnostic.interrupted {
		t.Fatal("execution fixture capture exceeded storage or left uncertain readers")
	}
	if fault == "spawn" {
		if failed.Process != nil || failed.ProcessState != nil || len(*syntheticCommands) != 0 || len(out.bytes) != 0 || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded {
			t.Fatal("failed-start fixture unexpectedly spawned or emitted output")
		}
	} else {
		assertHelperReaped(t, []*exec.Cmd{failed})
		if len(*syntheticCommands) != 1 || (*syntheticCommands)[0] != failed {
			t.Fatal("execution fault command provenance missing")
		}
		switch fault {
		case "nonzero":
			if failed.ProcessState.ExitCode() != 17 || out.exceeded || diagnostic.exceeded {
				t.Fatal("nonzero execution fault not confirmed")
			}
		case "signal":
			status, ok := failed.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || out.exceeded || diagnostic.exceeded {
				t.Fatal("signal execution fault not confirmed")
			}
		case "stderr":
			if !failed.ProcessState.Success() || len(diagnostic.bytes) == 0 || out.exceeded || diagnostic.exceeded {
				t.Fatal("successful diagnostic execution fault not confirmed")
			}
		case "stderr-over":
			if !diagnostic.exceeded || out.exceeded {
				t.Fatal("stderr cap execution fault not confirmed")
			}
		case "stdout-over":
			if !out.exceeded || diagnostic.exceeded || len(diagnostic.bytes) != 0 {
				t.Fatal("stdout cap execution fault not confirmed")
			}
		}
	}
	if state.executor == nil || !state.executor.unusable || state.executor.pending != nil || state.lifetime.close() != nil || state.lifetime.close() != nil || identityShutdownPending() {
		t.Fatal("execution rejection lost confirmed cleanup")
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	copiedOwner, copiedSources := identityOwner{state: state}, *state.sources
	if copiedOwner.revalidate() != errIdentityOwner || copiedOwner.close() != nil || copiedSources.Revalidate() == nil {
		t.Fatal("terminal execution owner/source copy resumed")
	}
	if inventory, inventoryErr := copiedSources.Inventory(); inventory != nil || inventoryErr == nil {
		t.Fatal("terminal execution source returned inventory")
	}
	if _, beginErr := state.lifetime.begin(); beginErr != errIdentityLifetime {
		t.Fatal("execution rejection permitted owner retry")
	}
	retried, retryErr := state.executor.observe(ctx, state.plan)
	if retryErr != errHelper || len(commands) != slot+1 || guards != 2*slot+1 {
		t.Fatal("unusable execution executor resumed")
	}
	for j := 0; j < 18; j++ {
		if len(observation(retried, j)) != 0 {
			t.Fatal("rejected execution retry retained partial output")
		}
	}
	if !state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil {
		t.Fatal("execution rejection retained usable sources")
	}
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("execution owner leaked source descriptor")
		}
	}
	syscall.Exit(0)
}
