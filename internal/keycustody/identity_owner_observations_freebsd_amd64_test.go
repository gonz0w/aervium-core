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
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// The parent never edits sources or the installed helper. One private wrapper
// confirms a valid installed lookup, then supplies synthetic bad stdout with a
// successful exit. The owner still captures actual credentials and sources.
func TestNativeIdentityOwnerObservations(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native observation fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for slot := 0; slot < 18; slot++ {
				for _, fault := range []string{"stale", "truncated"} {
					t.Run(fmt.Sprintf("slot-%02d/%s", slot, fault), func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer cancel()
						cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerObservationsChild$", "--", "--aervium-owner-observations", role.name, strconv.Itoa(slot), fault) // #nosec G204 -- current disposable test binary only.
						cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
						cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
						out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
						cmd.Stdout, cmd.Stderr = out, diagnostic
						if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
							t.Fatal("native zero-exit observation fixture failed")
						}
						assertHelperReaped(t, []*exec.Cmd{cmd})
					})
				}
			}
		})
	}
}

func nativeObservationConfig(t *testing.T) *durableconfig.Config {
	t.Helper()
	c, err := durableconfig.Parse([]byte(strings.NewReplacer(
		"\"writer_uid\":101", "\"writer_uid\":41001", "\"migrator_uid\":102", "\"migrator_uid\":41002", "\"postgres_uid\":103", "\"postgres_uid\":41003", "\"operator_gid\":301", "\"operator_gid\":41301", "\"socket_gid\":302", "\"socket_gid\":41302",
	).Replace(fixtureConfig)))
	if err != nil {
		t.Fatal("native observation config invalid")
	}
	return c
}

func TestNativeIdentityOwnerObservationsChild(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "--aervium-owner-observations" {
		t.Skip("disposable native observation child only")
	}
	role, fault := os.Args[len(os.Args)-3], os.Args[len(os.Args)-1]
	slot, err := strconv.Atoi(os.Args[len(os.Args)-2])
	if err != nil || slot < 0 || slot >= 18 || (fault != "stale" && fault != "truncated") {
		t.Fatal("unknown observation fixture point")
	}
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	} else if role != "writer" {
		t.Fatal("unknown observation role")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("observation wrapper binary missing")
	}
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
					arguments := append([]string{"-test.run=^TestNativeIdentityOwnerObservationHelper$", "--", "--aervium-owner-observation-helper", role, strconv.Itoa(slot), fault}, args...)
					cmd = exec.CommandContext(child, binary, arguments...) // #nosec G204 -- current disposable test binary with private fixed fixture arguments.
					cmd.Dir, cmd.Env = "/", []string{"LC_ALL=C"}
				}
				commands = append(commands, cmd)
				return cmd
			}
		}
		if point == "before-guard" {
			guards++
		}
	})
	if o != nil || err != errIdentityOwner || ctx.Err() != nil || state == nil || state.sources == nil || len(fds) == 0 || len(commands) != slot+1 || guards != 2*(slot+1) {
		t.Fatal("bad successful observation delivered authority or passed its slot")
	}
	assertHelperReaped(t, commands)
	for _, cmd := range commands {
		if cmd.ProcessState == nil || !cmd.ProcessState.Success() {
			t.Fatal("execution failure masqueraded as zero-exit observation fault")
		}
	}
	if state.executor == nil || !state.executor.unusable || state.executor.pending != nil || state.lifetime.close() != nil || state.lifetime.close() != nil || identityShutdownPending() {
		t.Fatal("observation rejection lost confirmed cleanup")
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	copiedOwner, copiedSources := identityOwner{state: state}, *state.sources
	if copiedOwner.revalidate() != errIdentityOwner || copiedOwner.close() != nil || copiedSources.Revalidate() == nil {
		t.Fatal("terminal observation owner/source copy resumed")
	}
	if inventory, inventoryErr := copiedSources.Inventory(); inventory != nil || inventoryErr == nil {
		t.Fatal("terminal observation source returned inventory")
	}
	if _, beginErr := state.lifetime.begin(); beginErr != errIdentityLifetime {
		t.Fatal("observation rejection permitted owner retry")
	}
	retried, retryErr := state.executor.observe(ctx, state.plan)
	if retryErr != errHelper || len(commands) != slot+1 || guards != 2*(slot+1) {
		t.Fatal("unusable observation executor resumed")
	}
	for j := 0; j < 18; j++ {
		if len(observation(retried, j)) != 0 {
			t.Fatal("rejected observation retry retained partial output")
		}
	}
	if !state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil {
		t.Fatal("observation rejection retained usable sources")
	}
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("observation owner leaked source descriptor")
		}
	}
	syscall.Exit(0)
}

func TestNativeIdentityOwnerObservationHelper(t *testing.T) {
	index := slices.Index(os.Args, "--aervium-owner-observation-helper")
	if index < 0 {
		t.Skip("disposable native zero-exit wrapper only")
	}
	if len(os.Args) < index+5 {
		t.Fatal("wrapper fixture arguments missing")
	}
	role, fault := os.Args[index+1], os.Args[index+3]
	slot, err := strconv.Atoi(os.Args[index+2])
	if err != nil || slot < 0 || slot >= 18 || (fault != "stale" && fault != "truncated") {
		t.Fatal("unknown wrapper fixture point")
	}
	want, _ := nativeOwnerCredentialProfile(t, role, "positive")
	actual, err := localidentity.CaptureCredentials()
	if err != nil || actual.RealUID != want.RealUID || actual.EffectiveUID != want.EffectiveUID || actual.SavedUID != want.SavedUID || actual.RealGID != want.RealGID || actual.EffectiveGID != want.EffectiveGID || actual.SavedGID != want.SavedGID || actual.Tainted || !slices.Equal(actual.Groups, want.Groups) {
		t.Fatal("wrapper inherited unexpected credentials")
	}
	sources, err := OpenIdentitySources()
	if err != nil {
		t.Fatal("wrapper inventory custody failed")
	}
	inventory, err := sources.Inventory()
	if err != nil {
		t.Fatal("wrapper inventory read failed")
	}
	plan, err := inventory.Plan(nativeObservationConfig(t))
	if err != nil {
		t.Fatal("wrapper observation plan invalid")
	}
	queries, err := plan.ObservationQueries()
	if err != nil || !slices.Equal(queries[slot], os.Args[index+4:]) {
		t.Fatal("wrapper query diverged from fixed plan")
	}
	var fds []int
	for _, chain := range sources.state.chains {
		for _, node := range chain.nodes {
			fds = append(fds, node.fd)
		}
	}
	if sources.Close() != nil {
		t.Fatal("wrapper source release unconfirmed")
	}
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("wrapper leaked source descriptor")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := getentCommand(ctx, queries[slot])
	out, diagnostic := &helperBuffer{limit: localidentity.MaxBytes, cancel: cancel}, &helperBuffer{limit: helperStderrLimit, cancel: cancel}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, diagnostic, time.Second
	if cmd.Run() != nil || ctx.Err() != nil || out.exceeded || diagnostic.exceeded || len(diagnostic.bytes) != 0 || len(out.bytes) < 2 || plan.CheckObservation(slot, out.bytes) != nil {
		t.Fatal("wrapper installed baseline observation invalid")
	}
	assertHelperReaped(t, []*exec.Cmd{cmd})
	bad := out.bytes[:1]
	if fault == "stale" {
		bad = staleNativeObservation(t, slot, out.bytes)
	}
	if plan.CheckObservation(slot, bad) != localidentity.ErrIdentity {
		t.Fatal("wrapper output mutation not confirmed")
	}
	if n, writeErr := os.Stdout.Write(bad); writeErr != nil || n != len(bad) {
		t.Fatal("wrapper output delivery failed")
	}
	// No test framework summary or coverage aggregation may append stdout.
	syscall.Exit(0)
}

func staleNativeObservation(t *testing.T, slot int, b []byte) []byte {
	t.Helper()
	lines := strings.Split(string(b), "\n")
	for j, line := range lines {
		fields := strings.Split(line, ":")
		if len(fields) < 3 || (slot == 0 && fields[2] != "41001") || (slot == 1 && fields[2] != "41201") {
			continue
		}
		if fields[2] == "41999" {
			t.Fatal("stale observation ID already present")
		}
		fields[2] = "41999"
		lines[j] = strings.Join(fields, ":")
		bad := []byte(strings.Join(lines, "\n"))
		if len(bad) != len(b) || slices.Equal(bad, b) {
			t.Fatal("stale observation did not preserve size")
		}
		return bad
	}
	t.Fatal("stale observation row missing")
	return nil
}
