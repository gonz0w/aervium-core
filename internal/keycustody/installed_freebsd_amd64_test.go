// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// These opt-in tests inspect installed public registries only in the disposable
// native lab. The external root fixture installs/restores synthetic accounts;
// no test changes credentials or registries in the observing process.
func TestInstalledHelper(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable fixture marker missing")
	}
	mode := os.Getenv("AERVIUM_LIBC_CASE")
	if mode != "positive" && mode != "stale" && mode != "truncated" && mode != "nss" && mode != "root" {
		t.Fatal("unknown installed fixture case")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("installed fixture binary missing")
	}
	for _, role := range []struct {
		name     string
		uid, gid uint32
	}{{"writer", 41001, 41201}, {"migrator", 41002, 41202}} {
		t.Run(mode+"-"+role.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestInstalledHelperChild$", "--", "--aervium-installed-helper", mode, role.name) // #nosec G204 -- current disposable test binary only.
			cmd.Dir, cmd.Env = "/", []string{"LC_ALL=C"}
			if mode != "root" {
				// FreeBSD COMPAT14 setgroups consumes the first entry as EGID.
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: role.uid, Gid: role.gid, Groups: []uint32{role.gid, 41301, 41302}}}
			}
			out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
			cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, diagnostic, time.Second
			if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
				t.Fatal("installed identity fixture failed")
			}
			assertHelperReaped(t, []*exec.Cmd{cmd})
		})
	}
}

func TestInstalledHelperChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-installed-helper" {
		t.Skip("disposable installed identity child only")
	}
	mode, role := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	var files [3]*os.File
	for j, path := range []string{"/etc/passwd", "/etc/group", "/etc/nsswitch.conf"} {
		f, err := os.Open(path) // #nosec G304 -- fixed public registry paths, opt-in disposable native test only.
		if err != nil {
			t.Fatal("installed public fixture unavailable")
		}
		files[j] = f
		defer f.Close()
	}
	i, err := localidentity.Read(files[0], files[1], files[2])
	if mode == "nss" {
		if i != nil || err != localidentity.ErrIdentity {
			t.Fatal("installed unsafe NSS admitted")
		}
		syscall.Exit(0) // No executor/child is created for rejected registry syntax.
	}
	if err != nil {
		t.Fatal("installed fixture inventory rejected")
	}
	c, err := durableconfig.Parse([]byte(strings.NewReplacer(
		"\"writer_uid\":101", "\"writer_uid\":41001",
		"\"migrator_uid\":102", "\"migrator_uid\":41002",
		"\"postgres_uid\":103", "\"postgres_uid\":41003",
		"\"operator_gid\":301", "\"operator_gid\":41301",
		"\"socket_gid\":302", "\"socket_gid\":41302",
	).Replace(fixtureConfig)))
	if err != nil {
		t.Fatal("installed fixture config rejected")
	}
	p, err := i.Plan(c)
	if err != nil {
		t.Fatal("installed fixture policy rejected")
	}
	before, err := localidentity.CaptureCredentials()
	if err != nil {
		t.Fatal("installed fixture credentials unavailable")
	}
	check := p.CheckWriter
	if role == "migrator" {
		check = p.CheckMigrator
	} else if role != "writer" {
		t.Fatal("unknown fixture role")
	}
	barriers := 0
	e := newHelperExecutor(func() error {
		barriers++
		current, err := localidentity.CaptureCredentials()
		if err != nil {
			return err
		}
		return check(before, current)
	})
	var commands []*exec.Cmd
	e.command = func(ctx context.Context, args []string) *exec.Cmd {
		cmd := getentCommand(ctx, args)
		commands = append(commands, cmd)
		return cmd
	}
	o, err := e.observe(context.Background(), p)
	assertHelperReaped(t, commands)
	switch mode {
	case "positive":
		if err != nil || len(commands) != 18 || barriers != 37 || p.CheckObservations(o) != nil {
			t.Fatal("installed complete libc agreement failed")
		}
	case "stale", "truncated":
		assertEmptyHelperResult(t, o)
		// The actual installed enumeration exits zero but fails complete equality;
		// require rejection after its first slot, no partial output, and no reuse.
		if err != errHelper || len(commands) != 1 || !commands[0].ProcessState.Success() || barriers != 2 {
			t.Fatal("zero-exit installed divergence admitted")
		}
		if _, err := e.observe(context.Background(), p); err != errHelper || len(commands) != 1 {
			t.Fatal("failed installed sequence reused")
		}
	case "root":
		assertEmptyHelperResult(t, o)
		if err != errHelper || len(commands) != 0 || barriers != 1 {
			t.Fatal("root installed lookup admitted")
		}
	default:
		t.Fatal("unknown installed child case")
	}
	syscall.Exit(0)
}
