// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

const registryPasswd = "root:*:0:0:Root:/root:/bin/sh\ntoor:*:0:0:Alias:/root:\nwriter_test:*:20001:20011:Writer:/var/empty:/usr/sbin/nologin\nmigrator_test:*:20002:20012:Migrator:/var/empty:/usr/sbin/nologin\npostgres_test:*:770:20013:Postgres:/var/empty:/usr/sbin/nologin\n"
const registryGroup = "wheel:*:0:root\nwriter_group:*:20011:\nmigrator_group:*:20012:\npostgres_group:*:20013:\noperators:*:20003:writer_test,migrator_test\nsockets:*:20004:writer_test,migrator_test,postgres_test\n"
const registryNSS = "passwd: files\ngroup: files\nhosts: files dns\n"
const registryHelper = "synthetic read-only helper bytes; never executed\n"

func registryFixture(t *testing.T) (string, [5]string) {
	t.Helper()
	if os.Getenv("AERVIUM_REGISTRY_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("requires explicit disposable FreeBSD root lab")
	}
	root := os.Getenv("AERVIUM_REGISTRY_ROOT")
	if root == "" {
		root = "/aervium-registry-tests"
	}
	base, e := os.MkdirTemp(root, "case-")
	if e != nil {
		t.Fatal("registry fixture allocation failed")
	}
	t.Cleanup(func() {
		if os.RemoveAll(base) != nil {
			t.Error("registry fixture cleanup failed")
		}
		// Finish the preceding installer's removal before another fixture
		// retains this shared ancestor (notably with UFS soft updates).
		registrySync(t, root)
	})
	for _, path := range []string{base, filepath.Join(base, "etc"), filepath.Join(base, "usr"), filepath.Join(base, "usr/bin")} {
		if path != base && os.Mkdir(path, 0755) != nil {
			t.Fatal("registry ancestor fixture failed")
		}
		if os.Chmod(path, 0755) != nil {
			t.Fatal("registry ancestor mode failed")
		}
	}
	paths := [5]string{filepath.Join(base, "etc/passwd"), filepath.Join(base, "etc/group"), filepath.Join(base, "etc/nsswitch.conf"), filepath.Join(base, "etc/pwd.db"), filepath.Join(base, "usr/bin/getent")}
	data := [5][]byte{[]byte(registryPasswd), []byte(registryGroup), []byte(registryNSS), {0, 1, 2, 0xff}, []byte(registryHelper)}
	for i, path := range paths {
		mode := os.FileMode(0644)
		if i == 4 {
			mode = 0555
		}
		if os.WriteFile(path, data[i], mode) != nil || os.Chown(path, 0, 0) != nil || os.Chmod(path, mode) != nil {
			t.Fatal("registry leaf fixture failed")
		}
	}
	// UFS soft updates may publish a delayed directory ctime from fixture
	// creation/removal during the later read. Model a finished root installer
	// by synchronizing files/directories before read-only custody begins.
	for _, path := range append(paths[:], filepath.Join(base, "etc"), filepath.Join(base, "usr/bin"), filepath.Join(base, "usr"), base, root) {
		registrySync(t, path)
	}
	return base, paths
}

func registrySync(t *testing.T, path string) {
	t.Helper()
	f, e := os.Open(path)
	if e != nil {
		t.Fatal("fixture synchronization open failed")
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil || closeErr != nil {
		t.Fatal("fixture synchronization failed")
	}
}

func registryPlan(t *testing.T, i *localidentity.Inventory) {
	t.Helper()
	c, e := durableconfig.Parse(syntheticConfig("/aervium-registry-control"))
	if e != nil {
		t.Fatal("synthetic config failed")
	}
	if p, e := i.Plan(c); e != nil || p == nil {
		t.Fatal("detached registry policy failed")
	}
}

func TestIdentitySourceACLProfile(t *testing.T) {
	a := nativeACL{MaxCount: 254, Count: 3}
	for i, tag := range []uint32{1, 4, 0x40} {
		a.Entries[i] = aclEntry{Tag: tag, ID: aclUndefinedID, Perm: 0x9248, Type: 0x100}
	}
	a.Entries[0].Perm = 0xfff9
	if !identityACLSafe(a, false) || !identityACLSafe(a, true) {
		t.Fatal("public ACL rejected")
	}
	for _, bit := range []uint32{1, 0x10, 0x20, 0x80, 0x100, 0x400, 0x800, 0x2000, 0x4000, 0x10000} {
		for index := 1; index < 3; index++ {
			b := a
			b.Entries[index].Perm |= bit
			if identityACLSafe(b, false) || identityACLSafe(b, true) != (bit == 1) {
				t.Fatal("public ACL rights boundary failed")
			}
		}
	}
	for _, mutate := range []func(*nativeACL){func(a *nativeACL) { a.Count = 4 }, func(a *nativeACL) { a.MaxCount = 3 }, func(a *nativeACL) { a.Spare[0] = 1 }, func(a *nativeACL) { a.Entries[1].Tag = 2 }, func(a *nativeACL) { a.Entries[1].Flags = 1 }, func(a *nativeACL) { a.Entries[2].Type = 0x200 }, func(a *nativeACL) { a.Entries[0].ID = 0 }} {
		b := a
		mutate(&b)
		if identityACLSafe(b, false) || identityACLSafe(b, true) {
			t.Fatal("extended public ACL admitted")
		}
	}
}

func TestNativeIdentitySources(t *testing.T) {
	_, paths := registryFixture(t)
	h, e := openIdentitySources(paths, nil)
	if e != nil {
		t.Fatal("valid registry rejected")
	}
	t.Cleanup(func() {
		if h.Close() != nil {
			t.Error("source close failed")
		}
	})
	if h.Revalidate() != nil {
		t.Fatal("fresh sources changed")
	}
	inventory, e := h.Inventory()
	if e != nil {
		t.Fatal("inventory unavailable")
	}
	registryPlan(t, inventory)
	*inventory = localidentity.Inventory{}
	inventory, e = h.Inventory()
	if e != nil {
		t.Fatal("detached assignment invalidated custody")
	}
	registryPlan(t, inventory)
	digest, e := h.HelperSHA256()
	if e != nil || digest != sha256.Sum256([]byte(registryHelper)) {
		t.Fatal("helper digest mismatch")
	}
	if offset, e := h.state.chains[3].file.Seek(0, io.SeekCurrent); e != nil || offset != 0 {
		t.Fatal("password database contents read")
	}
	for _, chain := range h.state.chains {
		for _, node := range chain.nodes {
			flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(node.fd), syscall.F_GETFL, 0)
			cloexec, _, errno2 := syscall.Syscall(syscall.SYS_FCNTL, uintptr(node.fd), syscall.F_GETFD, 0)
			if errno != 0 || errno2 != 0 || flags&(syscall.O_NONBLOCK|syscall.O_ACCMODE) != syscall.O_NONBLOCK || cloexec&syscall.FD_CLOEXEC == 0 {
				t.Fatal("unsafe source descriptor flags")
			}
		}
	}
	for _, v := range []any{h, *h} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(format, v) != "[identity source custody redacted]" {
				t.Fatal("custody diagnostic exposed")
			}
		}
	}
	copied := *h
	if copied.Close() != nil || h.Revalidate() != ErrIdentitySources || h.Close() != nil {
		t.Fatal("copied lifetime not shared")
	}
	if i, e := h.Inventory(); i != nil || e != ErrIdentitySources {
		t.Fatal("closed inventory exposed")
	}
	if digest, e := h.HelperSHA256(); digest != [32]byte{} || e != ErrIdentitySources {
		t.Fatal("closed helper digest exposed")
	}
	failedClose, e := openIdentitySources(paths, nil)
	if e != nil || failedClose.state.chains[0].file.Close() != nil {
		t.Fatal("close failure fixture failed")
	}
	if failedClose.Close() != ErrIdentitySources || failedClose.Revalidate() != ErrIdentitySources || failedClose.Close() != ErrIdentitySources {
		t.Fatal("failed close permitted reuse")
	}
	for _, chain := range failedClose.state.chains {
		for _, node := range chain.nodes {
			if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(node.fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
				t.Fatal("close failure left another descriptor open")
			}
		}
	}
	for _, zero := range []*IdentitySources{nil, {}} {
		if zero.Revalidate() != ErrIdentitySources || zero.Close() != ErrIdentitySources {
			t.Fatal("zero lifetime accepted")
		}
		if i, e := zero.Inventory(); i != nil || e != ErrIdentitySources {
			t.Fatal("zero inventory exposed")
		}
		if d, e := zero.HelperSHA256(); d != [32]byte{} || e != ErrIdentitySources {
			t.Fatal("zero digest exposed")
		}
	}
}

func TestNativeIdentitySourceRejections(t *testing.T) {
	for index, label := range []string{"passwd", "group", "nss", "pwd-db", "helper"} {
		for _, kind := range []string{"missing", "owner", "gid", "writable", "mode", "setid", "directory", "fifo", "symlink", "hardlink", "empty", "oversize", "acl"} {
			t.Run(label+"/"+kind, func(t *testing.T) {
				base, paths := registryFixture(t)
				path := paths[index]
				var e error
				switch kind {
				case "missing":
					e = os.Remove(path)
				case "owner":
					e = os.Chown(path, 20001, 0)
				case "gid":
					e = os.Chown(path, 0, 20003)
				case "writable":
					e = os.Chmod(path, 0664)
				case "mode":
					e = os.Chmod(path, 0600)
				case "setid":
					e = os.Chmod(path, os.ModeSetuid|0644)
				case "directory":
					if e = os.Remove(path); e == nil {
						e = os.Mkdir(path, 0644)
					}
				case "fifo":
					if e = os.Remove(path); e == nil {
						e = syscall.Mkfifo(path, 0644)
					}
				case "symlink":
					if e = os.Remove(path); e == nil {
						e = os.Symlink(filepath.Join(base, "absent"), path)
					}
				case "hardlink":
					e = os.Link(path, filepath.Join(base, "alias"))
				case "empty":
					e = os.Truncate(path, 0)
				case "oversize":
					limit := int64(localidentity.MaxBytes)
					if index >= 3 {
						limit = maxIdentityBinaryBytes
					}
					e = os.Truncate(path, limit+1)
				case "acl":
					var fs syscall.Statfs_t
					if syscall.Statfs(path, &fs) != nil {
						t.Fatal("fixture fs unavailable")
					}
					if fs.Fstypename != ([16]int8{'z', 'f', 's'}) {
						t.Skip("ZFS ACL case qualified separately")
					}
					if addNamedACL(path) != nil {
						t.Fatal("named ACL fixture failed")
					}
				}
				if e != nil {
					t.Fatal("rejection fixture failed")
				}
				if h, e := openIdentitySources(paths, nil); h != nil || e != ErrIdentitySources {
					if h != nil {
						_ = h.Close()
					}
					t.Fatal("unsafe registry source admitted")
				}
			})
		}
	}
	for _, tc := range []struct {
		name  string
		index int
		bytes string
	}{
		{"invalid-passwd", 0, "bad\n"}, {"invalid-group", 1, "bad\n"}, {"remote-nss", 2, "passwd: ldap\ngroup: files\n"}, {"overlong-passwd-line", 0, strings.Repeat("a", localidentity.MaxLineBytes) + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, paths := registryFixture(t)
			if os.WriteFile(paths[tc.index], []byte(tc.bytes), 0644) != nil {
				t.Fatal("grammar fixture failed")
			}
			if h, e := openIdentitySources(paths, nil); h != nil || e != ErrIdentitySources {
				if h != nil {
					_ = h.Close()
				}
				t.Fatal("malformed inventory admitted")
			}
		})
	}
	for _, kind := range []string{"writable-ancestor", "owned-ancestor", "symlink-ancestor", "invalid-path"} {
		t.Run(kind, func(t *testing.T) {
			base, paths := registryFixture(t)
			switch kind {
			case "writable-ancestor":
				if os.Chmod(filepath.Join(base, "etc"), 0775) != nil {
					t.Fatal("ancestor mode fixture failed")
				}
			case "owned-ancestor":
				if os.Chown(filepath.Join(base, "usr"), 20001, 0) != nil {
					t.Fatal("ancestor owner fixture failed")
				}
			case "symlink-ancestor":
				if os.Rename(filepath.Join(base, "etc"), filepath.Join(base, "other")) != nil || os.Symlink(filepath.Join(base, "other"), filepath.Join(base, "etc")) != nil {
					t.Fatal("ancestor link fixture failed")
				}
			case "invalid-path":
				paths[4] = "/bad/../getent"
			}
			if h, e := openIdentitySources(paths, nil); h != nil || e != ErrIdentitySources {
				if h != nil {
					_ = h.Close()
				}
				t.Fatal("unsafe source walk admitted")
			}
		})
	}
}

func TestNativeIdentitySourceSubstitution(t *testing.T) {
	for index, label := range []string{"passwd", "group", "nss", "pwd-db", "helper"} {
		for _, barrier := range []string{"before-open", "before-read", "after-read", "retained"} {
			t.Run(label+"/"+barrier, func(t *testing.T) {
				_, paths := registryFixture(t)
				changed := false
				replace := func() {
					changed = true
					path := paths[index]
					if os.Rename(path, path+".old") != nil {
						t.Fatal("substitution fixture rename failed")
					}
					bytes, e := os.ReadFile(path + ".old")
					mode := os.FileMode(0644)
					if index == 4 {
						mode = 0555
					}
					if e != nil || os.WriteFile(path, bytes, mode) != nil || os.Chmod(path, mode) != nil {
						t.Fatal("substitution fixture failed")
					}
				}
				h, e := openIdentitySources(paths, func(_ *identitySourceState, which int, point string) {
					if !changed && point == barrier && (which == index || which == -1) {
						replace()
					}
				})
				if barrier == "retained" {
					if e != nil {
						t.Fatal("retained source fixture admission failed")
					}
					replace()
					if h.Revalidate() != ErrIdentitySources || !h.state.closed {
						t.Fatal("retained substitution remained active")
					}
					if i, e := h.Inventory(); i != nil || e != ErrIdentitySources {
						t.Fatal("invalidated inventory exposed")
					}
					if h.Close() != nil {
						t.Fatal("invalidated lifetime close failed")
					}
				} else if h != nil || e != ErrIdentitySources || !changed {
					if h != nil {
						_ = h.Close()
					}
					t.Fatal("source substitution admitted")
				}
			})
		}
	}
	for _, kind := range []string{"ancestor-edge", "mode", "bytes", "acl", "closed-leaf"} {
		t.Run(kind, func(t *testing.T) {
			base, paths := registryFixture(t)
			h, e := openIdentitySources(paths, nil)
			if e != nil {
				t.Fatal("retained source fixture failed")
			}
			t.Cleanup(func() { _ = h.Close() })
			switch kind {
			case "ancestor-edge":
				if os.Rename(filepath.Join(base, "etc"), filepath.Join(base, "old")) != nil {
					t.Fatal("ancestor edge fixture failed")
				}
			case "mode":
				if os.Chmod(paths[0], 0664) != nil {
					t.Fatal("retained mode fixture failed")
				}
			case "bytes":
				if os.WriteFile(paths[1], []byte(registryGroup+"# changed\n"), 0644) != nil {
					t.Fatal("retained byte fixture failed")
				}
			case "acl":
				var fs syscall.Statfs_t
				if syscall.Statfs(paths[0], &fs) != nil {
					t.Fatal("fixture fs unavailable")
				}
				if fs.Fstypename != ([16]int8{'z', 'f', 's'}) {
					t.Skip("ZFS ACL case qualified separately")
				}
				if addNamedACL(paths[0]) != nil {
					t.Fatal("retained ACL fixture failed")
				}
			case "closed-leaf":
				if h.state.chains[0].file.Close() != nil {
					t.Fatal("closed descriptor fixture failed")
				}
			}
			if h.Revalidate() != ErrIdentitySources || !h.state.closed {
				t.Fatal("retained change not invalidated")
			}
		})
	}
}

func TestNativeIdentitySourceLifetimeCleanup(t *testing.T) {
	_, paths := registryFixture(t)
	var original syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
		t.Fatal("FD limit unavailable")
	}
	bounded := original
	bounded.Cur = 64
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &bounded) != nil {
		t.Fatal("FD limit fixture failed")
	}
	defer func() {
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
			t.Error("FD limit restoration failed")
		}
	}()
	for count := 0; count < 100; count++ {
		h, e := openIdentitySources(paths, nil)
		if e != nil {
			t.Fatal("repeated custody admission leaked descriptors")
		}
		var wg sync.WaitGroup
		for index := 0; index < 4; index++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if h.Revalidate() != nil {
					t.Error("concurrent fresh validation failed")
				}
			}()
		}
		wg.Wait()
		copied := *h
		for index := 0; index < 4; index++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if copied.Close() != nil {
					t.Error("shared concurrent close failed")
				}
			}()
		}
		wg.Wait()
		if h.Revalidate() != ErrIdentitySources {
			t.Fatal("closed state became reusable")
		}
	}
	bad := paths
	bad[4] = "/missing-registry-helper"
	for count := 0; count < 100; count++ {
		if h, e := openIdentitySources(bad, nil); h != nil || e != ErrIdentitySources {
			t.Fatal("partial failure leaked a usable result")
		}
	}
}

func TestNativeIdentitySourceRejectedFilesystem(t *testing.T) {
	if os.Getenv("AERVIUM_REGISTRY_REJECT_FS") != "1" {
		t.Skip("qualified in explicit unsupported filesystem phases")
	}
	_, paths := registryFixture(t)
	if h, e := openIdentitySources(paths, nil); h != nil || e != ErrIdentitySources {
		if h != nil {
			_ = h.Close()
		}
		t.Fatal("unsupported registry filesystem admitted")
	}
}

func TestNativeIdentitySourceReaders(t *testing.T) {
	base, _ := registryFixture(t)
	binary, e := os.Executable()
	if e != nil {
		t.Fatal("reader test binary unavailable")
	}
	for index, role := range []string{"writer", "migrator"} {
		t.Run(role, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			uid, gid := uint32(20001+index), uint32(20011+index)
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestNativeIdentitySourceReaderChild$", "-test.count=1")
			cmd.Dir = "/"
			cmd.Env = []string{"AERVIUM_REGISTRY_CHILD_BASE=" + base, "AERVIUM_REGISTRY_CHILD_ROLE=" + role}
			cmd.WaitDelay = time.Second
			// Go's COMPAT14 setgroups removes the first effective-GID element.
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid, 20003, 20004}}}
			if cmd.Run() != nil {
				t.Fatal("actual non-root registry reader failed")
			}
		})
	}
}

func TestNativeIdentitySourceReaderChild(t *testing.T) {
	base := os.Getenv("AERVIUM_REGISTRY_CHILD_BASE")
	if base == "" {
		t.Skip("parent executes actual non-root readers")
	}
	paths := [5]string{filepath.Join(base, "etc/passwd"), filepath.Join(base, "etc/group"), filepath.Join(base, "etc/nsswitch.conf"), filepath.Join(base, "etc/pwd.db"), filepath.Join(base, "usr/bin/getent")}
	before, e := localidentity.CaptureCredentials()
	if e != nil {
		t.Fatal("reader kernel capture failed")
	}
	h, e := openIdentitySources(paths, nil)
	if e != nil {
		t.Fatal("reader source custody failed")
	}
	defer func() {
		if h.Close() != nil {
			t.Error("reader close failed")
		}
	}()
	inventory, e := h.Inventory()
	if e != nil {
		t.Fatal("reader inventory unavailable")
	}
	config, e := durableconfig.Parse(syntheticConfig("/aervium-registry-control"))
	if e != nil {
		t.Fatal("reader config fixture failed")
	}
	plan, e := inventory.Plan(config)
	if e != nil {
		t.Fatal("reader inventory policy failed")
	}
	after, e := localidentity.CaptureCredentials()
	if e != nil {
		t.Fatal("reader post-capture failed")
	}
	role := os.Getenv("AERVIUM_REGISTRY_CHILD_ROLE")
	if role == "writer" {
		if plan.CheckWriter(before, after) != nil || plan.CheckMigrator(before, after) != localidentity.ErrIdentity {
			t.Fatal("writer kernel policy failed")
		}
	} else if role == "migrator" {
		if plan.CheckMigrator(before, after) != nil || plan.CheckWriter(before, after) != localidentity.ErrIdentity {
			t.Fatal("migrator kernel policy failed")
		}
	} else {
		t.Fatal("unknown reader role fixture")
	}
	if _, e := h.HelperSHA256(); e != nil || h.Revalidate() != nil {
		t.Fatal("reader helper custody failed")
	}
	for _, path := range paths {
		if f, e := os.OpenFile(path, os.O_WRONLY, 0); e == nil {
			_ = f.Close()
			t.Fatal("non-root registry mutation permitted")
		}
	}
}

func TestNativeIdentitySourceSizeBoundaries(t *testing.T) {
	for index, label := range []string{"passwd", "group", "nss", "pwd-db", "helper"} {
		t.Run(label, func(t *testing.T) {
			_, paths := registryFixture(t)
			if index >= 3 {
				if os.Truncate(paths[index], maxIdentityBinaryBytes) != nil {
					t.Fatal("binary size boundary fixture failed")
				}
			} else {
				data, e := os.ReadFile(paths[index])
				if e != nil {
					t.Fatal("public boundary fixture read failed")
				}
				for remaining := localidentity.MaxBytes - len(data); remaining > 0; {
					size := remaining
					if size > localidentity.MaxLineBytes {
						size = localidentity.MaxLineBytes
					}
					if size == 1 {
						data = append(data, '\n')
					} else {
						data = append(data, []byte("#"+strings.Repeat("a", size-2)+"\n")...)
					}
					remaining -= size
				}
				if os.WriteFile(paths[index], data, 0644) != nil {
					t.Fatal("public size boundary fixture failed")
				}
			}
			h, e := openIdentitySources(paths, nil)
			if e != nil {
				t.Fatal("exact source size limit rejected")
			}
			defer func() {
				if h.Close() != nil {
					t.Error("size boundary close failed")
				}
			}()
			if offset, e := h.state.chains[3].file.Seek(0, io.SeekCurrent); e != nil || offset != 0 {
				t.Fatal("bounded password database read")
			}
			if h.Revalidate() != nil {
				t.Fatal("exact size boundary changed")
			}
		})
	}
}
