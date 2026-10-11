// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

var nativeOwnerCredentialModes = []string{
	"positive", "wrong-uid", "wrong-gid", "root-gid", "missing-group", "extra-group", "root-group", "root",
	"real-uid", "effective-uid", "saved-uid", "real-gid", "effective-gid", "saved-gid", "tainted",
}

// Root only launches disposable credential-isolated workers. Privilege changes
// below occur in fresh child tests, never in production or the parent process.
func TestNativeIdentityOwnerCredentials(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native credential fixture binary missing")
	}
	for _, role := range []string{"writer", "migrator"} {
		t.Run(role, func(t *testing.T) {
			for _, mode := range nativeOwnerCredentialModes {
				t.Run(mode, func(t *testing.T) {
					want, privileged := nativeOwnerCredentialProfile(t, role, mode)
					uid, gid := want.RealUID, want.EffectiveGID
					groups := want.Groups
					if privileged {
						uid = 0
						gid = 41201
						if role == "migrator" {
							gid = 41202
						}
						groups = []uint32{gid, 41301, 41302}
					}
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentityOwnerCredentialsChild$", "--", "--aervium-owner-credentials", role, mode) // #nosec G204 -- current disposable test binary only.
					cmd.Dir, cmd.Env, cmd.WaitDelay = "/", []string{"LC_ALL=C"}, time.Second
					// Go's COMPAT14 ABI treats the first element as the effective
					// GID. Include it explicitly, then the intended normalized set.
					vector := []uint32{gid}
					for _, group := range groups {
						if group != gid {
							vector = append(vector, group)
						}
					}
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: vector}}
					out, diagnostic := &helperBuffer{limit: 4096, cancel: cancel}, &helperBuffer{limit: 4096, cancel: cancel}
					cmd.Stdout, cmd.Stderr = out, diagnostic
					if cmd.Run() != nil || len(diagnostic.bytes) != 0 || out.exceeded || diagnostic.exceeded || ctx.Err() != nil {
						t.Fatal("native credential admission fixture failed")
					}
					assertHelperReaped(t, []*exec.Cmd{cmd})
				})
			}
		})
	}
}

func nativeOwnerCredentialProfile(t *testing.T, role, mode string) (localidentity.Credentials, bool) {
	t.Helper()
	uid, gid := uint32(41001), uint32(41201)
	if role == "migrator" {
		uid, gid = 41002, 41202
	} else if role != "writer" {
		t.Fatal("unknown credential fixture role")
	}
	c := localidentity.Credentials{RealUID: uid, EffectiveUID: uid, SavedUID: uid, RealGID: gid, EffectiveGID: gid, SavedGID: gid}
	supplementary := []uint32{41301, 41302}
	privileged := false
	switch mode {
	case "positive":
	case "wrong-uid", "root":
		uid = 41003
		if mode == "root" {
			uid = 0
		}
		c.RealUID, c.EffectiveUID, c.SavedUID = uid, uid, uid
	case "wrong-gid", "root-gid":
		gid = 41203
		if mode == "root-gid" {
			gid = 0
		}
		c.RealGID, c.EffectiveGID, c.SavedGID = gid, gid, gid
	case "missing-group":
		supplementary = []uint32{41302}
	case "extra-group":
		supplementary = append(supplementary, 41203)
	case "root-group":
		supplementary = append(supplementary, 0)
	case "real-uid", "effective-uid", "saved-uid", "real-gid", "effective-gid", "saved-gid", "tainted":
		privileged, c.Tainted = true, true
		switch mode {
		case "real-uid":
			c.RealUID = 41003
		case "effective-uid":
			c.EffectiveUID = 41003
		case "saved-uid":
			c.SavedUID = 41003
		case "real-gid":
			c.RealGID = 41203
		case "effective-gid":
			c.EffectiveGID = 41203
		case "saved-gid":
			c.SavedGID = 41203
		}
	default:
		t.Fatal("unknown credential fixture mode")
	}
	c.Groups = append(supplementary, c.EffectiveGID)
	slices.Sort(c.Groups)
	return c, privileged
}

func TestNativeIdentityOwnerCredentialsChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "--aervium-owner-credentials" {
		t.Skip("disposable native credential admission child only")
	}
	role, mode := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	want, privileged := nativeOwnerCredentialProfile(t, role, mode)
	if privileged {
		if os.Geteuid() != 0 {
			t.Fatal("credential mutation fixture lacks initial privilege")
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_SETRESGID, uintptr(want.RealGID), uintptr(want.EffectiveGID), uintptr(want.SavedGID)); errno != 0 {
			t.Fatal("disposable GID fixture mutation failed")
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_SETRESUID, uintptr(want.RealUID), uintptr(want.EffectiveUID), uintptr(want.SavedUID)); errno != 0 {
			t.Fatal("disposable UID fixture mutation failed")
		}
	}
	actual, err := localidentity.CaptureCredentials()
	if err != nil || actual.RealUID != want.RealUID || actual.EffectiveUID != want.EffectiveUID || actual.SavedUID != want.SavedUID || actual.RealGID != want.RealGID || actual.EffectiveGID != want.EffectiveGID || actual.SavedGID != want.SavedGID || actual.Tainted != want.Tainted || !slices.Equal(actual.Groups, want.Groups) {
		t.Fatal("actual kernel credential fixture not established")
	}
	c, err := durableconfig.Parse([]byte(strings.NewReplacer(
		"\"writer_uid\":101", "\"writer_uid\":41001", "\"migrator_uid\":102", "\"migrator_uid\":41002", "\"postgres_uid\":103", "\"postgres_uid\":41003", "\"operator_gid\":301", "\"operator_gid\":41301", "\"socket_gid\":302", "\"socket_gid\":41302",
	).Replace(fixtureConfig)))
	if err != nil {
		t.Fatal("native credential config invalid")
	}
	r := identityWriter
	if role == "migrator" {
		r = identityMigrator
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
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
		}
	})
	if ctx.Err() != nil || identityShutdownPending() {
		t.Fatal("credential rejection lost caller lifetime or retained shutdown root")
	}
	if mode == "positive" {
		if o == nil || err != nil || state == nil || len(commands) != 18 || guards != 38 {
			t.Fatal("positive native credential owner failed")
		}
		copied := *o
		if copied.revalidate() != nil || guards != 39 || copied.close() != nil || o.close() != nil || copied.revalidate() != errIdentityOwner || o.revalidate() != errIdentityOwner {
			t.Fatal("positive copied credential owner lifetime failed")
		}
	} else if o != nil || err != errIdentityOwner || len(commands) != 0 || guards != 0 {
		t.Fatal("invalid credentials started helper or returned partial owner")
	}
	preSource := privileged || mode == "wrong-uid" || mode == "root"
	if preSource {
		if state != nil || len(fds) != 0 {
			t.Fatal("early credential rejection acquired owner resources")
		}
	} else {
		if state == nil || state.sources == nil || len(fds) == 0 || state.lifetime.close() != nil || state.lifetime.close() != nil {
			t.Fatal("credential source cleanup missing")
		}
		requireLifetimeTerminal(t, state.lifetime, identityClosed)
		copiedOwner, copiedSources := identityOwner{state: state}, *state.sources
		if copiedOwner.revalidate() != errIdentityOwner || copiedOwner.close() != nil || copiedSources.Revalidate() == nil {
			t.Fatal("terminal credential owner/source copy resumed")
		}
		if inventory, inventoryErr := copiedSources.Inventory(); inventory != nil || inventoryErr == nil {
			t.Fatal("terminal credential source returned inventory")
		}
		if _, beginErr := state.lifetime.begin(); beginErr != errIdentityLifetime {
			t.Fatal("credential rejection permitted owner retry")
		}
		if !state.sources.state.closed || state.sources.state.active || state.sources.state.releaseErr != nil || (state.executor != nil && state.executor.pending != nil) {
			t.Fatal("credential rejection retained usable resources")
		}
		for _, fd := range fds {
			if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
				t.Fatal("credential owner leaked source descriptor")
			}
		}
	}
	assertHelperReaped(t, commands)
	if identityShutdownPending() {
		t.Fatal("credential cleanup retained shutdown root")
	}
	syscall.Exit(0)
}
