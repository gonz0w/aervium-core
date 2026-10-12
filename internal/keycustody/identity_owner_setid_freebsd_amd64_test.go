// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Only the root parent prepares synthetic executables in the disposable VM.
// Credential transitions occur at exec, not through worker credential repair.
func TestNativeIdentityOwnerSetID(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native set-ID fixture binary missing")
	}
	image, err := os.ReadFile(binary) // #nosec G304 -- current disposable test binary only.
	if err != nil || len(image) == 0 {
		t.Fatal("native set-ID fixture image unavailable")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(role.name, func(t *testing.T) {
			for _, mode := range []string{"plain", "setuid", "setgid"} {
				t.Run(mode, func(t *testing.T) {
					path := "/aervium-installed-helper-tests/setid-" + role.name + "-" + mode
					profile := os.FileMode(0555)
					uid, gid := role.uid, role.gid
					if mode == "setuid" {
						profile |= os.ModeSetuid
						uid = 41003
					} else if mode == "setgid" {
						profile |= os.ModeSetgid
						gid = 41203
					}
					f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- fixed disposable fixture paths only.
					if err != nil {
						t.Fatal("native set-ID executable creation failed")
					}
					t.Cleanup(func() {
						if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
							t.Fatal("native set-ID executable cleanup failed")
						}
					})
					n, writeErr := f.Write(image)
					ownerErr := f.Chown(int(role.uid), int(role.gid))
					modeErr := f.Chmod(profile)
					syncErr, closeErr := f.Sync(), f.Close()
					if writeErr != nil || n != len(image) || ownerErr != nil || modeErr != nil || syncErr != nil || closeErr != nil {
						t.Fatal("native set-ID executable profile failed")
					}
					info, err := os.Lstat(path)
					if err != nil || !info.Mode().IsRegular() || info.Mode() != profile || info.Size() != int64(len(image)) {
						t.Fatal("native set-ID executable mode/size unconfirmed")
					}
					stat := info.Sys().(*syscall.Stat_t)
					copied, err := os.ReadFile(path) // #nosec G304 -- fixed disposable fixture paths only.
					if err != nil || stat.Uid != role.uid || stat.Gid != role.gid || stat.Nlink != 1 || !bytes.Equal(image, copied) || sha256.Sum256(image) != sha256.Sum256(copied) {
						t.Fatal("native set-ID executable identity/bytes unconfirmed")
					}
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, path, "-test.run=^TestNativeIdentityOwnerSetIDChild$", "--", "--aervium-owner-setid", role.name, mode) // #nosec G204 -- byte-verified current test binary, disposable VM only.
					cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid, 41301, 41302}}}
					out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
					cmd.Stdout, cmd.Stderr = out, diagnostic
					if cmd.Run() != nil || len(out.bytes) != 0 || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
						t.Fatal("native set-ID executable worker failed")
					}
					assertHelperReaped(t, []*exec.Cmd{cmd})
					if os.Remove(path) != nil {
						t.Fatal("native set-ID executable immediate cleanup failed")
					}
					// Cleanup also verifies absence on early failures, without
					// treating process exit as owner-resource cleanup.
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatal("native set-ID executable remained")
					}
				})
			}
		})
	}
}

func TestNativeIdentityOwnerSetIDChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-owner-setid" {
		t.Skip("disposable native set-ID executable child only")
	}
	var limit syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit) != nil || limit.Cur != 64 {
		t.Fatal("native exec worker FD limit unconfirmed")
	}
	role, mode := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	want, _ := nativeOwnerCredentialProfile(t, role, "positive")
	if mode == "setuid" {
		want.RealUID, want.Tainted = 41003, true
	} else if mode == "setgid" {
		want.RealGID, want.Tainted = 41203, true
	} else if mode != "plain" {
		t.Fatal("unknown set-ID fixture mode")
	}
	actual, err := localidentity.CaptureCredentials()
	if err != nil || actual.RealUID != want.RealUID || actual.EffectiveUID != want.EffectiveUID || actual.SavedUID != want.SavedUID || actual.RealGID != want.RealGID || actual.EffectiveGID != want.EffectiveGID || actual.SavedGID != want.SavedGID || actual.Tainted != want.Tainted || !slices.Equal(actual.Groups, want.Groups) {
		t.Fatal("actual exec-established kernel profile unconfirmed")
	}
	r := identityWriter
	fixed := newWriterIdentityOwner
	if role == "migrator" {
		r, fixed = identityMigrator, newMigratorIdentityOwner
	}
	if mode == "plain" {
		// Reuse the positive eighteen-query, one-release, FD, copied
		// lifetime and hook checks without another exec or credential syscall.
		record := nativeOwnerCycle(t, r, "close", nil)
		record.cancel()
		nativeCycleTerminalCopy(t, record)
		syscall.Exit(0)
	}
	c, err := durableconfig.Parse([]byte(strings.NewReplacer(
		"\"writer_uid\":101", "\"writer_uid\":41001", "\"migrator_uid\":102", "\"migrator_uid\":41002", "\"postgres_uid\":103", "\"postgres_uid\":41003", "\"operator_gid\":301", "\"operator_gid\":41301", "\"socket_gid\":302", "\"socket_gid\":41302",
	).Replace(fixtureConfig)))
	if err != nil {
		t.Fatal("native set-ID config invalid")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	baseline := nativeCycleOpenFDs(t)
	barriers := 0
	for attempt := 0; attempt < 2; attempt++ {
		o, err := fixed(ctx, c)
		if o != nil || err != errIdentityOwner {
			t.Fatal("fixed owner accepted set-ID executable credentials")
		}
		o, err = admitIdentityOwner(ctx, c, r, func(*identityOwnerState, string) { barriers++ })
		if o != nil || err != errIdentityOwner || barriers != 0 || ctx.Err() != nil || identityShutdownPending() {
			t.Fatal("set-ID rejection acquired owner resources or enabled retry")
		}
	}
	runtime.GC()
	runtime.GC()
	if nativeCycleOpenFDs(t) != baseline || identityShutdownPending() {
		t.Fatal("early set-ID rejection changed FD mask or retained resources")
	}
	syscall.Exit(0)
}
