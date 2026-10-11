// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

func TestNativeHelperRoles(t *testing.T) {
	if os.Getenv("AERVIUM_HELPER_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated native root fixture only")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 101, 201}, {"migrator", 102, 202}} {
		t.Run(role.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeHelperRoleChild$", "--", "--aervium-native-helper", role.name) // #nosec G204 -- current disposable test binary only.
			cmd.Dir, cmd.Env = "/", []string{"LC_ALL=C"}
			// Go's FreeBSD COMPAT14 setgroups consumes its first entry as
			// effective GID. Actual non-root credentials are fixture-only.
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 301, 302}}}
			out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
			cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, diagnostic, time.Second
			if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
				t.Fatal("actual non-root helper fixture failed")
			}
			assertHelperReaped(t, []*exec.Cmd{cmd})
		})
	}
	// Actual native root is rejected by policy before a fixture child starts.
	e, commands, _ := helperFixture(t, "positive")
	p := fixturePlan(t)
	e.guard = func() error {
		c, err := localidentity.CaptureCredentials()
		if err != nil {
			return err
		}
		return p.CheckWriter(c, c)
	}
	if _, err := e.observe(context.Background(), p); err != errHelper || len(*commands) != 0 {
		t.Fatal("root helper execution admitted")
	}
}

func TestNativeHelperRoleChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--aervium-native-helper" {
		t.Skip("disposable numeric role fixture only")
	}
	role := os.Args[len(os.Args)-1]
	p := fixturePlan(t)
	before, err := localidentity.CaptureCredentials()
	if err != nil {
		syscall.Exit(101)
	}
	check := p.CheckWriter
	if role == "migrator" {
		check = p.CheckMigrator
	} else if role != "writer" {
		syscall.Exit(102)
	}
	if check(before, before) != nil {
		syscall.Exit(103)
	}
	e, commands, _ := helperFixture(t, "positive")
	e.guard = func() error {
		current, err := localidentity.CaptureCredentials()
		if err != nil {
			return err
		}
		return check(before, current)
	}
	o, err := e.observe(context.Background(), p)
	if err != nil || p.CheckObservations(o) != nil || len(*commands) != 18 {
		syscall.Exit(104)
	}
	assertHelperReaped(t, *commands)
	syscall.Exit(0)
}
