// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// Go uses COMPAT14 setgroups: prepend the effective GID to each test-only
// SysProcAttr group vector; the 15.1 kernel strips that first element.
// Every privilege-changing call below is confined to a disposable child test.
// No production code changes identities or reads an installed user inventory.
func TestNativeKernelCredentials(t *testing.T) {
	if os.Getenv("AERVIUM_KERNEL_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("requires explicit disposable FreeBSD root lab")
	}
	binary, e := os.Executable()
	if e != nil {
		t.Fatal("test executable unavailable")
	}
	p := fixturePlan(t)
	c, e := CaptureCredentials()
	if e != nil || c.RealUID != 0 || c.EffectiveUID != 0 || c.SavedUID != 0 || p.CheckWriter(c, c) != ErrIdentity || p.CheckMigrator(c, c) != ErrIdentity {
		t.Fatal("root observation or rejection failed")
	}
	scenarios := []struct {
		name     string
		uid, gid uint32
		groups   []uint32
	}{
		{"writer", 101, 201, []uint32{301, 302}}, {"migrator", 102, 202, []uint32{301, 302}},
		{"missing-group", 101, 201, []uint32{301}}, {"extra-group", 101, 201, []uint32{301, 302, 901}}, {"root-group", 101, 201, []uint32{0, 301, 302}},
		{"real-uid", 0, 0, []uint32{301, 302}}, {"effective-uid", 0, 0, []uint32{301, 302}}, {"saved-uid", 0, 0, []uint32{301, 302}},
		{"real-gid", 0, 0, []uint32{301, 302}}, {"effective-gid", 0, 0, []uint32{301, 302}}, {"saved-gid", 0, 0, []uint32{301, 302}}, {"tainted", 0, 0, []uint32{301, 302}},
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeKernelChild$", "-test.count=1")
			cmd.Dir = "/"
			cmd.Env = []string{"AERVIUM_KERNEL_CHILD=" + tc.name}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: tc.uid, Gid: tc.gid, Groups: append([]uint32{tc.gid}, tc.groups...)}}
			cmd.WaitDelay = time.Second
			if cmd.Run() != nil {
				t.Fatal("isolated kernel assertion child failed")
			}
		})
	}
	// A real set-ID executable owned by an unprivileged synthetic UID exercises
	// exec taint without elevating to root. The VM runner supplies a public test
	// binary; only this disposable copy receives the special mode.
	dir, e := os.MkdirTemp("/aervium-kernel-tests", "setid-")
	if e != nil {
		t.Fatal("set-ID fixture allocation failed")
	}
	t.Cleanup(func() {
		if os.RemoveAll(dir) != nil {
			t.Error("set-ID fixture cleanup failed")
		}
	})
	if os.Chmod(dir, 0755) != nil {
		t.Fatal("fixture search mode failed")
	}
	bytes, e := os.ReadFile(binary)
	if e != nil {
		t.Fatal("fixture binary read failed")
	}
	path := filepath.Join(dir, "child.test")
	if os.WriteFile(path, bytes, 0555) != nil || os.Chown(path, 101, 201) != nil || os.Chmod(path, os.ModeSetuid|0555) != nil {
		t.Fatal("set-ID fixture preparation failed")
	}
	info, e := os.Stat(path)
	if e != nil || info.Mode()&os.ModeSetuid == 0 || info.Mode().Perm() != 0555 {
		t.Fatal("set-ID fixture mode not established")
	}
	t.Run("exec-taint", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "-test.run=^TestNativeKernelChild$", "-test.count=1")
		cmd.Dir = "/"
		cmd.Env = []string{"AERVIUM_KERNEL_CHILD=exec-taint"}
		cmd.WaitDelay = time.Second
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 102, Gid: 201, Groups: []uint32{201, 301, 302}}}
		if cmd.Run() != nil {
			t.Fatal("set-ID executable taint assertion failed")
		}
	})
	// Repeated read-only observations allocate no descriptors or child processes.
	var before, after syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &before) != nil {
		t.Fatal("descriptor limit query failed")
	}
	after = before
	after.Cur = 64
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &after) != nil {
		t.Fatal("descriptor limit fixture failed")
	}
	defer func() {
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &before) != nil {
			t.Error("descriptor limit restoration failed")
		}
	}()
	for i := 0; i < 200; i++ {
		if _, e := CaptureCredentials(); e != nil {
			t.Fatal("repeated bounded capture failed")
		}
	}
}

func TestNativeKernelChild(t *testing.T) {
	scenario := os.Getenv("AERVIUM_KERNEL_CHILD")
	if scenario == "" {
		t.Skip("parent executes isolated numeric credential child")
	}
	uid := [3]uint32{101, 101, 101}
	gid := [3]uint32{201, 201, 201}
	taint := false
	if scenario == "migrator" {
		uid = [3]uint32{102, 102, 102}
		gid = [3]uint32{202, 202, 202}
	}
	switch scenario {
	case "real-uid":
		uid[0] = 0
	case "effective-uid":
		uid[1] = 0
	case "saved-uid":
		uid[2] = 0
	case "real-gid":
		gid[0] = 0
	case "effective-gid":
		gid[1] = 0
	case "saved-gid":
		gid[2] = 0
	}
	switch scenario {
	case "real-uid", "effective-uid", "saved-uid", "real-gid", "effective-gid", "saved-gid", "tainted":
		if _, _, e := syscall.Syscall(syscall.SYS_SETRESGID, uintptr(gid[0]), uintptr(gid[1]), uintptr(gid[2])); e != 0 {
			t.Fatal("child GID fixture failed")
		}
		if _, _, e := syscall.Syscall(syscall.SYS_SETRESUID, uintptr(uid[0]), uintptr(uid[1]), uintptr(uid[2])); e != 0 {
			t.Fatal("child UID fixture failed")
		}
		taint = true
	case "exec-taint":
		uid = [3]uint32{102, 101, 101}
		taint = true
	}
	c, e := CaptureCredentials()
	if e != nil || c.RealUID != uid[0] || c.EffectiveUID != uid[1] || c.SavedUID != uid[2] || c.RealGID != gid[0] || c.EffectiveGID != gid[1] || c.SavedGID != gid[2] || c.Tainted != taint {
		t.Fatal("kernel triplet or taint capture failed")
	}
	want := []uint32{201, 301, 302}
	switch scenario {
	case "migrator":
		want = []uint32{202, 301, 302}
	case "missing-group":
		want = []uint32{201, 301}
	case "extra-group":
		want = []uint32{201, 301, 302, 901}
	case "root-group":
		want = []uint32{0, 201, 301, 302}
	case "effective-gid":
		want = []uint32{0, 301, 302}
	}
	if !slices.Equal(c.Groups, want) {
		t.Fatal("kernel group observation failed")
	}
	after, e := CaptureCredentials()
	if e != nil {
		t.Fatal("post capture failed")
	}
	p := fixturePlan(t)
	result := p.CheckWriter(c, after)
	other := p.CheckMigrator(c, after)
	if scenario == "writer" {
		if result != nil || other != ErrIdentity {
			t.Fatal("writer native policy failed")
		}
	} else if scenario == "migrator" {
		if other != nil || result != ErrIdentity {
			t.Fatal("migrator native policy failed")
		}
	} else if result != ErrIdentity || other != ErrIdentity {
		t.Fatal("privileged or mismatched native policy admitted")
	}
}
