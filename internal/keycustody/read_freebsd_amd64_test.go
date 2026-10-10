// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

func syntheticRing() []byte {
	var material [32]byte
	var id [16]byte
	for i := range material {
		material[i] = byte(i)
	}
	for i := range id {
		id[i] = byte(48 + i)
	}
	return []byte(`{"format":"aervium-wrapping-keys","version":1,"keys":[{"id":"` + hex.EncodeToString(id[:]) + `","key":"` + base64.RawURLEncoding.EncodeToString(material[:]) + `"}]}` + "\n")
}

func TestNativeACLABI(t *testing.T) {
	var a nativeACL
	var e aclEntry
	if unsafe.Sizeof(a) != 4088 || unsafe.Sizeof(e) != 16 || unsafe.Offsetof(a.Entries) != 24 || unsafe.Offsetof(e.ID) != 4 || unsafe.Offsetof(e.Perm) != 8 || unsafe.Offsetof(e.Type) != 12 || unsafe.Offsetof(e.Flags) != 14 {
		t.Fatal("FreeBSD ACL ABI mismatch")
	}
}

func TestConstrainedACLProfile(t *testing.T) {
	var a nativeACL
	a.MaxCount = 254
	a.Count = 3
	for i, tag := range []uint32{1, 4, 0x40} {
		a.Entries[i] = aclEntry{Tag: tag, ID: aclUndefinedID, Perm: 0x9240, Type: 0x100}
	}
	a.Entries[0].Perm = 0xfff9
	if !aclSafe(a, true) || !aclSafe(a, false) {
		t.Fatal("private base profile rejected")
	}
	mutations := []func(*nativeACL){
		func(a *nativeACL) { a.Count = 4 }, func(a *nativeACL) { a.MaxCount = 3 }, func(a *nativeACL) { a.Spare[0] = 1 },
		func(a *nativeACL) { a.Entries[1].Tag = 2 }, func(a *nativeACL) { a.Entries[1].ID = 1 },
		func(a *nativeACL) { a.Entries[1].Type = 0x200 }, func(a *nativeACL) { a.Entries[1].Flags = 0x80 },
		func(a *nativeACL) { a.Entries[2].Tag = 4 }, func(a *nativeACL) { a.Entries[0].Perm |= 0x10000 },
	}
	for _, change := range mutations {
		b := a
		change(&b)
		if aclSafe(b, true) || aclSafe(b, false) {
			t.Fatal("extended/unknown ACL admitted")
		}
	}
	for _, bit := range []uint32{0x8, 0x1, 0x10, 0x20, 0x80, 0x100, 0x400, 0x800, 0x2000, 0x4000} {
		for _, i := range []int{1, 2} {
			b := a
			b.Entries[i].Perm |= bit
			if aclSafe(b, true) {
				t.Fatal("private ACL grants non-owner data/search/mutation")
			}
			wantPublic := bit == 0x8 || bit == 0x1
			if aclSafe(b, false) != wantPublic {
				t.Fatal("ancestor mutation ACL boundary failed")
			}
		}
	}
}

func nativeFixture(t *testing.T) (string, string) {
	t.Helper()
	if os.Getenv("AERVIUM_CUSTODY_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("requires explicit disposable FreeBSD root lab")
	}
	base, err := os.MkdirTemp("/aervium-custody-tests", "case-")
	if err != nil {
		t.Fatal("private fixture allocation failed")
	}
	t.Cleanup(func() {
		if os.RemoveAll(base) != nil {
			t.Error("private fixture cleanup failed")
		}
	})
	dir := filepath.Join(base, "keys")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("private key directory failed")
	}
	path := filepath.Join(dir, "ring")
	if os.WriteFile(path, syntheticRing(), 0600) != nil {
		t.Fatal("private ring fixture failed")
	}
	return base, path
}

func TestNativeReadKeyFile(t *testing.T) {
	_, path := nativeFixture(t)
	ring, err := ReadKeyFile(path, 0)
	if err != nil || ring == nil {
		t.Fatal("native valid ring rejected")
	}
	encoded, err := ring.Encode()
	if err != nil || string(encoded) != string(syntheticRing()) {
		t.Fatal("native ring content mismatch")
	}
}

func TestNativeRejections(t *testing.T) {
	for _, name := range []string{"file-mode", "file-special-mode", "wrong-file-owner", "key-dir-mode", "key-dir-owner", "unsafe-parent", "special-parent", "symlink-file", "symlink-directory", "fifo", "directory-file", "hardlink", "empty", "oversized", "invalid-json", "missing", "wrong-expected-owner", "named-acl", "ancestor-acl", "private-dir-acl"} {
		t.Run(name, func(t *testing.T) {
			base, path := nativeFixture(t)
			dir := filepath.Dir(path)
			uid := uint32(0)
			var err error
			switch name {
			case "file-mode":
				err = os.Chmod(path, 0640)
			case "file-special-mode":
				err = syscall.Chmod(path, 04600)
			case "wrong-file-owner":
				err = os.Chown(path, 1, 1)
			case "key-dir-mode":
				err = os.Chmod(dir, 0750)
			case "key-dir-owner":
				err = os.Chown(dir, 1, 1)
			case "unsafe-parent":
				err = os.Chmod(base, 0770)
			case "special-parent":
				err = syscall.Chmod(base, 01700)
			case "symlink-file":
				if os.Rename(path, path+"-old") != nil {
					t.Fatal("fixture rename failed")
				}
				err = os.Symlink(path+"-old", path)
			case "symlink-directory":
				if os.Rename(dir, dir+"-old") != nil {
					t.Fatal("fixture directory rename failed")
				}
				err = os.Symlink(dir+"-old", dir)
			case "fifo":
				if os.Remove(path) != nil {
					t.Fatal("fixture removal failed")
				}
				err = syscall.Mkfifo(path, 0600)
			case "directory-file":
				if os.Remove(path) != nil {
					t.Fatal("fixture removal failed")
				}
				err = os.Mkdir(path, 0600)
			case "hardlink":
				err = os.Link(path, path+"-link")
			case "empty":
				err = os.WriteFile(path, nil, 0600)
			case "oversized":
				err = os.WriteFile(path, make([]byte, 16385), 0600)
			case "invalid-json":
				err = os.WriteFile(path, []byte("{}"), 0600)
			case "missing":
				err = os.Remove(path)
			case "wrong-expected-owner":
				uid = 1
			case "named-acl", "ancestor-acl", "private-dir-acl":
				target := path
				if name == "ancestor-acl" {
					target = base
				}
				if name == "private-dir-acl" {
					target = dir
				}
				err = addNamedACL(target)
			}
			if err != nil {
				t.Fatal("native negative fixture failed")
			}
			if ring, err := ReadKeyFile(path, uid); ring != nil || err != ErrAdmission {
				t.Fatal("unsafe native file admitted or variable error")
			}
		})
	}
}

// Use the descriptor syscall to construct an extended synthetic ACL. No shell,
// pathname ACL utility, inherited environment or production key is involved.
func addNamedACL(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var a nativeACL
	a.MaxCount = 254
	_, _, errno := syscall.Syscall(syscall.SYS___ACL_GET_FD, uintptr(fd), 4, uintptr(unsafe.Pointer(&a)))
	if errno != 0 {
		return errno
	}
	if a.Count >= 254 {
		return ErrAdmission
	}
	a.Entries[a.Count] = aclEntry{Tag: 2, ID: 1, Perm: 0x8, Type: 0x100}
	a.Count++
	_, _, errno = syscall.Syscall(syscall.SYS___ACL_SET_FD, uintptr(fd), 4, uintptr(unsafe.Pointer(&a)))
	if errno != 0 {
		return errno
	}
	return nil
}

func TestNativeServiceOwner(t *testing.T) {
	base, path := nativeFixture(t)
	for _, name := range []string{base, filepath.Dir(path), path} {
		if os.Chown(name, 20001, 20001) != nil {
			t.Fatal("service-owner fixture failed")
		}
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("test executable unavailable")
	}
	cmd := exec.Command(binary, "-test.run=^TestNativeServiceChild$", "-test.timeout=10s")
	cmd.Env = []string{"AERVIUM_CUSTODY_CHILD_PATH=" + path}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 20001, Gid: 20001, Groups: []uint32{20001}}}
	if cmd.Run() != nil {
		t.Fatal("non-root service owner failed native read boundary")
	}
}

func TestNativeServiceChild(t *testing.T) {
	path := os.Getenv("AERVIUM_CUSTODY_CHILD_PATH")
	if path == "" {
		t.Skip("isolated non-root child only")
	}
	if os.Geteuid() != 20001 || os.Getegid() != 20001 {
		t.Fatal("child retained privileged identity")
	}
	if ring, err := ReadKeyFile(path, 20001); ring == nil || err != nil {
		t.Fatal("service-owner read failed")
	}
	if ring, err := ReadKeyFile(path, 0); ring != nil || err != ErrAdmission {
		t.Fatal("wrong authoritative owner admitted")
	}
}

func TestNativeDescriptorCleanup(t *testing.T) {
	_, path := nativeFixture(t)
	var original syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
		t.Fatal("descriptor limit unavailable")
	}
	limited := original
	limited.Cur = 64
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limited) != nil {
		t.Fatal("descriptor limit fixture failed")
	}
	defer func() {
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
			t.Error("descriptor limit cleanup failed")
		}
	}()
	for i := 0; i < 200; i++ {
		if ring, err := ReadKeyFile(path, 0); ring == nil || err != nil {
			t.Fatal("positive descriptor leak")
		}
		if ring, err := ReadKeyFile(path+"-missing", 0); ring != nil || err != ErrAdmission {
			t.Fatal("negative descriptor leak")
		}
	}
}

func TestNativeRejectedFilesystem(t *testing.T) {
	if os.Getenv("AERVIUM_CUSTODY_REJECT_FS") != "1" {
		t.Skip("isolated unsupported-filesystem fixture only")
	}
	_, path := nativeFixture(t)
	if ring, err := ReadKeyFile(path, 0); ring != nil || err != ErrAdmission {
		t.Fatal("unqualified filesystem admitted")
	}
}

func TestNativeSubstitutionBarriers(t *testing.T) {
	for _, name := range []string{"before-open-file", "before-open-fifo", "before-read-write", "after-read-mode", "after-read-entry", "after-read-directory", "after-read-ancestor", "after-read-acl"} {
		t.Run(name, func(t *testing.T) {
			base, path := nativeFixture(t)
			dir := filepath.Dir(path)
			hit := false
			hook := func(stage string) {
				wanted := "after-read"
				if name == "before-open-file" || name == "before-open-fifo" {
					wanted = "before-open"
				}
				if name == "before-read-write" {
					wanted = "before-read"
				}
				if stage != wanted {
					return
				}
				hit = true
				var err error
				switch name {
				case "before-open-file", "after-read-entry":
					if os.Rename(path, path+"-old") != nil {
						t.Fatal("barrier rename failed")
					}
					err = os.WriteFile(path, syntheticRing(), 0600)
				case "before-open-fifo":
					if os.Remove(path) != nil {
						t.Fatal("barrier removal failed")
					}
					err = syscall.Mkfifo(path, 0600)
				case "before-read-write":
					err = os.WriteFile(path, syntheticRing(), 0600)
				case "after-read-mode":
					err = os.Chmod(path, 0640)
				case "after-read-directory":
					if os.Rename(dir, dir+"-old") != nil {
						t.Fatal("barrier directory rename failed")
					}
					err = os.Mkdir(dir, 0700)
				case "after-read-ancestor":
					moved := base + "-old"
					if os.Rename(base, moved) != nil {
						t.Fatal("barrier ancestor rename failed")
					}
					t.Cleanup(func() {
						if os.RemoveAll(moved) != nil {
							t.Error("moved fixture cleanup failed")
						}
					})
					err = os.Mkdir(base, 0700)
				case "after-read-acl":
					err = addNamedACL(path)
				}
				if err != nil {
					t.Fatal("barrier injection failed")
				}
			}
			if ring, err := readKeyFile(path, 0, hook); ring != nil || err != ErrAdmission || !hit {
				t.Fatal("substitution barrier failed to reject")
			}
		})
	}
}

func TestNativeOpenFlags(t *testing.T) {
	_, path := nativeFixture(t)
	parent, err := syscall.Open(filepath.Dir(path), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal("parent fixture open failed")
	}
	defer syscall.Close(parent)
	fd, err := openAt(parent, "ring", false)
	if err != nil {
		t.Fatal("descriptor helper open failed")
	}
	defer syscall.Close(fd)
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC == 0 {
		t.Fatal("descriptor inherited across exec")
	}
	flags, _, errno = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_NONBLOCK == 0 {
		t.Fatal("descriptor may block on substituted special file")
	}
	for _, name := range []string{"", ".", "..", "a/b", "a\x00b"} {
		if _, err := openAt(parent, name, false); err != ErrAdmission {
			t.Fatal("non-component relative open admitted")
		}
	}
	if _, err := openAt(-1, "ring", false); err != ErrAdmission {
		t.Fatal("invalid parent descriptor admitted")
	}
}
