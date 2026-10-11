// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// Root mutation and non-root admission are separate disposable processes.
// The fixture exchanges only fixed one-byte barriers, never source contents.
func TestNativeIdentityOwnerEdges(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native edge fixture binary missing")
	}
	points := []string{"after-source"}
	for guard := 1; guard <= 39; guard++ {
		points = append(points, fmt.Sprintf("guard-%02d", guard))
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for _, source := range []struct{ name, path string }{
				{"passwd", "/etc/passwd"}, {"group", "/etc/group"}, {"nss", "/etc/nsswitch.conf"}, {"db", "/etc/pwd.db"}, {"helper", "/usr/bin/getent"},
			} {
				for _, point := range points {
					t.Run(source.name+"/"+point, func(t *testing.T) {
						fixture := nativeOwnerEdgeFixture(t, source.path)
						ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
						defer cancel()
						cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerEdgesChild$", "--", "--aervium-owner-edge", role.name, point) // #nosec G204 -- current disposable test binary only.
						cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
						cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
						input, err := cmd.StdinPipe()
						if err != nil {
							t.Fatal("edge fixture input unavailable")
						}
						defer input.Close()
						output, err := cmd.StdoutPipe()
						if err != nil {
							t.Fatal("edge fixture output unavailable")
						}
						defer output.Close()
						diagnostic := &helperBuffer{limit: 4096, cancel: cancel}
						cmd.Stderr = diagnostic
						started, waited := false, false
						defer func() {
							cancel()
							if started && !waited {
								_ = cmd.Wait()
							}
						}() // Reap/kill before fixture's registered restoration cleanup.
						if cmd.Start() != nil {
							t.Fatal("edge fixture worker unavailable")
						}
						started = true
						var frame [1]byte
						if _, err := io.ReadFull(output, frame[:]); err != nil || frame[0] != '!' || fixture.replace() != nil {
							t.Fatal("edge substitution barrier failed")
						}
						if _, err := input.Write([]byte{'+'}); err != nil {
							t.Fatal("edge substitution acknowledgement failed")
						}
						// The worker proves source/child/hook cleanup before requesting
						// restoration. It then checks that restoration cannot repair it.
						if _, err := io.ReadFull(output, frame[:]); err != nil || frame[0] != '?' || fixture.restore() != nil {
							t.Fatal("edge restoration barrier failed")
						}
						if _, err := input.Write([]byte{'+'}); err != nil {
							t.Fatal("edge restoration acknowledgement failed")
						}
						out := &helperBuffer{limit: 4096, cancel: cancel}
						_, readErr := io.Copy(out, output)
						waitErr := cmd.Wait()
						waited = true
						if readErr != nil || waitErr != nil || len(out.bytes) != 0 || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
							t.Fatal("native source-edge fixture failed")
						}
						assertHelperReaped(t, []*exec.Cmd{cmd})
					})
				}
			}
		})
	}
}

type nativeEdgeFixture struct {
	path, replacement, backup string
	original                  []byte
	info                      os.FileInfo
	moved                     bool
}

func nativeOwnerEdgeFixture(t *testing.T, path string) *nativeEdgeFixture {
	t.Helper()
	f := &nativeEdgeFixture{path: path, replacement: path + ".aervium-owner-edge-replacement", backup: path + ".aervium-owner-edge-original"}
	for _, name := range []string{f.replacement, f.backup} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("edge fixture left-over path")
		}
	}
	var err error
	f.info, err = os.Lstat(path)
	if err != nil || !f.info.Mode().IsRegular() || f.info.Size() < 1 || f.info.Size() > maxIdentityBinaryBytes {
		t.Fatal("edge fixture original profile invalid")
	}
	f.original, err = nativeEdgeBytes(path)
	if err != nil || int64(len(f.original)) != f.info.Size() {
		t.Fatal("edge fixture original unavailable")
	}
	t.Cleanup(func() {
		if f.restore() != nil {
			t.Fatal("edge fixture original restoration failed")
		}
		if err := os.Remove(f.replacement); err != nil && !os.IsNotExist(err) {
			t.Fatal("edge fixture replacement cleanup failed")
		}
		if _, err := os.Lstat(f.backup); !os.IsNotExist(err) {
			t.Fatal("edge fixture backup remained")
		}
	})
	replacement, err := os.OpenFile(f.replacement, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- fixed dedicated-VM source paths only.
	if err != nil {
		t.Fatal("edge fixture replacement unavailable")
	}
	defer replacement.Close()
	if n, err := replacement.Write(f.original); err != nil || n != len(f.original) || replacement.Chown(0, 0) != nil || replacement.Chmod(f.info.Mode().Perm()) != nil || replacement.Sync() != nil || replacement.Close() != nil {
		t.Fatal("edge fixture replacement copy failed")
	}
	copied, err := nativeEdgeBytes(f.replacement)
	info, statErr := os.Lstat(f.replacement)
	if err != nil || statErr != nil || !bytes.Equal(copied, f.original) || os.SameFile(info, f.info) || info.Mode().Perm() != f.info.Mode().Perm() {
		t.Fatal("edge fixture distinct byte-identical copy unconfirmed")
	}
	return f
}

func nativeEdgeBytes(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- fixed dedicated-VM original/replacement paths only.
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxIdentityBinaryBytes+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil || len(b) == 0 || len(b) > maxIdentityBinaryBytes {
		return nil, errIdentityOwner
	}
	return b, nil
}

func (f *nativeEdgeFixture) replace() error {
	if os.Rename(f.path, f.backup) != nil {
		return errIdentityOwner
	}
	f.moved = true
	if os.Rename(f.replacement, f.path) != nil {
		return errIdentityOwner
	}
	return nil
}

func (f *nativeEdgeFixture) restore() error {
	if f.moved {
		if os.Rename(f.backup, f.path) != nil {
			return errIdentityOwner
		}
		f.moved = false
	}
	b, err := nativeEdgeBytes(f.path)
	info, statErr := os.Lstat(f.path)
	if err != nil || statErr != nil || !os.SameFile(info, f.info) || info.Mode().Perm() != f.info.Mode().Perm() || sha256.Sum256(b) != sha256.Sum256(f.original) {
		return errIdentityOwner
	}
	return nil
}

func TestNativeIdentityOwnerEdgesChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-owner-edge" {
		t.Skip("disposable native source-edge child only")
	}
	role, point := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	} else if role != "writer" {
		t.Fatal("unknown owner role")
	}
	target := 0
	if point != "after-source" {
		var err error
		target, err = strconv.Atoi(strings.TrimPrefix(point, "guard-"))
		if err != nil || target < 1 || target > 39 || !strings.HasPrefix(point, "guard-") {
			t.Fatal("unknown source-edge guard")
		}
	}
	c, err := durableconfig.Parse([]byte(strings.NewReplacer(
		"\"writer_uid\":101", "\"writer_uid\":41001", "\"migrator_uid\":102", "\"migrator_uid\":41002", "\"postgres_uid\":103", "\"postgres_uid\":41003", "\"operator_gid\":301", "\"operator_gid\":41301", "\"socket_gid\":302", "\"socket_gid\":41302",
	).Replace(fixtureConfig)))
	if err != nil {
		t.Fatal("native source-edge config invalid")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var state *identityOwnerState
	var commands []*exec.Cmd
	var fds []int
	guards, exchanges := 0, 0
	exchange := func(marker byte) {
		if _, err := os.Stdout.Write([]byte{marker}); err != nil {
			t.Fatal("source-edge fixture barrier output failed")
		}
		var frame [1]byte
		if _, err := io.ReadFull(os.Stdin, frame[:]); err != nil || frame[0] != '+' {
			t.Fatal("source-edge fixture barrier input failed")
		}
		exchanges++
	}
	o, err := admitIdentityOwner(ctx, c, r, func(s *identityOwnerState, barrier string) {
		state = s
		if barrier == "after-source" {
			for _, chain := range s.sources.state.chains {
				for _, node := range chain.nodes {
					fds = append(fds, node.fd)
				}
			}
		}
		if barrier == "before-observe" {
			s.executor.command = func(child context.Context, args []string) *exec.Cmd {
				cmd := getentCommand(child, args)
				commands = append(commands, cmd)
				return cmd
			}
		}
		if barrier == "before-guard" {
			guards++
		}
		if (target == 0 && barrier == "after-source") || (target != 0 && barrier == "before-guard" && guards == target) {
			if len(commands) != min(18, target/2) {
				t.Fatal("source-edge preceding child count wrong")
			}
			assertHelperReaped(t, commands)
			exchange('!')
		}
	})
	if state == nil || state.sources == nil || len(fds) == 0 {
		t.Fatal("source-edge retained source proof missing")
	}
	if target == 39 {
		if o == nil || err != nil || guards != 38 || len(commands) != 18 {
			t.Fatal("source-edge retained admission failed")
		}
		copied := *o
		if copied.revalidate() != errIdentityOwner {
			t.Fatal("substituted source admitted retained authority")
		}
	} else if o != nil || err != errIdentityOwner {
		t.Fatal("substituted source returned partial owner")
	}
	if ctx.Err() != nil || guards != target || len(commands) != min(18, target/2) || exchanges != 1 || state.lifetime.close() != nil || identityShutdownPending() {
		t.Fatal("source-edge guard or terminal cleanup unconfirmed")
	}
	requireLifetimeTerminal(t, state.lifetime, identityClosed)
	assertHelperReaped(t, commands)
	if (state.executor != nil && state.executor.pending != nil) || !state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil {
		t.Fatal("source-edge failure retained usable sources or child")
	}
	for _, fd := range fds {
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
			t.Fatal("source-edge invalidation leaked descriptor")
		}
	}
	exchange('?')                       // Original path is restored only after confirmed cleanup above.
	view := identityOwner{state: state} // Unpublished-state fixture, not admission.
	sourcesCopy := *state.sources
	if view.revalidate() != errIdentityOwner || view.close() != nil || sourcesCopy.Revalidate() != ErrIdentitySources || sourcesCopy.Close() != nil {
		t.Fatal("restored path repaired terminal copied state")
	}
	if inventory, err := sourcesCopy.Inventory(); inventory != nil || err != ErrIdentitySources {
		t.Fatal("restored path exposed stale inventory")
	}
	if _, err := state.lifetime.begin(); err != errIdentityLifetime || exchanges != 2 || guards != target || len(commands) != min(18, target/2) {
		t.Fatal("restored path permitted retry or later helper")
	}
	syscall.Exit(0)
}
