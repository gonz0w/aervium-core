// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func syntheticConfig(control string) []byte {
	return []byte(`{"format":"aervium-durable-config","version":1,"account_id":"111111111111","owners":{"writer_uid":20001,"migrator_uid":20002,"postgres_uid":770,"operator_gid":20003,"socket_gid":20004},"database":{"name":"aervium_lab","socket_dir":"/aervium-native-socket","port":55432,"data_dir":"/aervium-native-data"},"paths":{"control_dir":"` + control + `","state_dir":"/aervium-native-state","key_file":"/aervium-native-keys/ring.json","backup_dir":"/aervium-native-backup","export_dir":"/aervium-native-export","profile_dir":"/aervium-native-profile"},"listen":{"iam_port":18443,"sts_port":18444}}` + "\n")
}

func configFixture(t *testing.T) (string, string) {
	t.Helper()
	if os.Getenv("AERVIUM_CONTROL_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("requires explicit disposable FreeBSD root lab")
	}
	base, err := os.MkdirTemp("/aervium-control-tests", "case-")
	if err != nil {
		t.Fatal("control fixture allocation failed")
	}
	t.Cleanup(func() {
		if os.RemoveAll(base) != nil {
			t.Error("control fixture cleanup failed")
		}
	})
	if os.Chmod(base, 0755) != nil {
		t.Fatal("fixture ancestor mode failed")
	}
	dir := filepath.Join(base, "control")
	if os.Mkdir(dir, 0750) != nil || os.Chown(dir, 0, 20003) != nil || os.Chmod(dir, 0750) != nil {
		t.Fatal("control directory fixture failed")
	}
	path := filepath.Join(dir, "config-v1.json")
	if os.WriteFile(path, syntheticConfig(dir), 0640) != nil || os.Chown(path, 0, 20003) != nil || os.Chmod(path, 0640) != nil {
		t.Fatal("control file fixture failed")
	}
	return base, path
}

func TestControlACLProfile(t *testing.T) {
	for _, kind := range []configObject{configDirectory, configFile} {
		a := nativeACL{MaxCount: 254, Count: 3}
		for i, tag := range []uint32{1, 4, 0x40} {
			a.Entries[i] = aclEntry{Tag: tag, ID: aclUndefinedID, Perm: 0x9240, Type: 0x100}
		}
		a.Entries[0].Perm = 0xfff9
		a.Entries[1].Perm |= 0x8
		if kind == configDirectory {
			a.Entries[1].Perm |= 0x1
		}
		if !configACLSafe(a, kind) || aclSafe(a, true) {
			t.Fatal("control ACL profile does not remain distinct from private-key profile")
		}
		for _, mutate := range []func(*nativeACL){
			func(a *nativeACL) { a.Count = 4 }, func(a *nativeACL) { a.MaxCount = 3 }, func(a *nativeACL) { a.Spare[1] = 1 },
			func(a *nativeACL) { a.Entries[1].Tag = 2 }, func(a *nativeACL) { a.Entries[1].ID = 20001 },
			func(a *nativeACL) { a.Entries[1].Type = 0x200 }, func(a *nativeACL) { a.Entries[1].Flags = 0x80 },
			func(a *nativeACL) { a.Entries[2].Tag = 4 }, func(a *nativeACL) { a.Entries[0].Perm |= 0x10000 },
			func(a *nativeACL) { a.Entries[1].Perm &^= 0x8 },
		} {
			b := a
			mutate(&b)
			if configACLSafe(b, kind) {
				t.Fatal("extended/unknown/incomplete control ACL admitted")
			}
		}
		for _, bit := range []uint32{0x1, 0x8, 0x10, 0x20, 0x80, 0x100, 0x400, 0x800, 0x2000, 0x4000} {
			for _, index := range []int{1, 2} {
				b := a
				b.Entries[index].Perm |= bit
				want := index == 1 && (bit == 0x8 || kind == configDirectory && bit == 0x1)
				if configACLSafe(b, kind) != want {
					t.Fatal("control ACL rights boundary failed")
				}
			}
		}
		if kind == configDirectory {
			b := a
			b.Entries[1].Perm &^= 0x1
			if configACLSafe(b, kind) {
				t.Fatal("missing group search admitted")
			}
		}
		if configACLSafe(a, configObject(255)) {
			t.Fatal("unknown object profile admitted")
		}
	}
}

func TestNativeReadConfig(t *testing.T) {
	_, path := configFixture(t)
	c, err := ReadConfig(path)
	if err != nil || c == nil {
		t.Fatal("valid native control file rejected")
	}
	v, err := c.Values()
	if err != nil || v.Paths.ControlDir != filepath.Dir(path) || v.Owners.OperatorGID != 20003 || v.AccountID != "111111111111" {
		t.Fatal("native configuration values differ")
	}
}

func TestNativeConfigRejections(t *testing.T) {
	for _, name := range []string{"file-mode", "file-special", "file-owner", "file-gid", "dir-mode", "dir-owner", "dir-gid", "ancestor-owner", "ancestor-mode", "ancestor-special", "symlink-file", "symlink-dir", "fifo", "directory-file", "hardlink", "empty", "oversized", "invalid-json", "missing", "filename", "parsed-gid", "parsed-path", "named-acl", "directory-acl", "ancestor-acl"} {
		t.Run(name, func(t *testing.T) {
			base, path := configFixture(t)
			dir := filepath.Dir(path)
			var err error
			switch name {
			case "file-mode":
				err = os.Chmod(path, 0660)
			case "file-special":
				err = syscall.Chmod(path, 04640)
			case "file-owner":
				err = os.Chown(path, 20001, 20003)
			case "file-gid":
				err = os.Chown(path, 0, 20004)
			case "dir-mode":
				err = os.Chmod(dir, 0770)
			case "dir-owner":
				err = os.Chown(dir, 20001, 20003)
			case "dir-gid":
				err = os.Chown(dir, 0, 20004)
			case "ancestor-owner":
				err = os.Chown(base, 20001, 20003)
			case "ancestor-mode":
				err = os.Chmod(base, 0775)
			case "ancestor-special":
				err = syscall.Chmod(base, 01755)
			case "symlink-file":
				if os.Rename(path, path+"-old") != nil {
					t.Fatal("rename failed")
				}
				err = os.Symlink(path+"-old", path)
			case "symlink-dir":
				if os.Rename(dir, dir+"-old") != nil {
					t.Fatal("rename failed")
				}
				err = os.Symlink(dir+"-old", dir)
			case "fifo":
				if os.Remove(path) != nil {
					t.Fatal("remove failed")
				}
				err = syscall.Mkfifo(path, 0640)
			case "directory-file":
				if os.Remove(path) != nil {
					t.Fatal("remove failed")
				}
				err = os.Mkdir(path, 0640)
			case "hardlink":
				err = os.Link(path, path+"-alias")
			case "empty":
				err = os.WriteFile(path, nil, 0640)
			case "oversized":
				err = os.WriteFile(path, make([]byte, 16385), 0640)
			case "invalid-json":
				err = os.WriteFile(path, []byte(`{}`), 0640)
			case "missing":
				err = os.Remove(path)
			case "filename":
				alternate := filepath.Join(dir, "other.json")
				err = os.Rename(path, alternate)
				path = alternate
			case "parsed-gid":
				err = os.WriteFile(path, []byte(strings.Replace(string(syntheticConfig(dir)), `"operator_gid":20003`, `"operator_gid":20005`, 1)), 0640)
			case "parsed-path":
				err = os.WriteFile(path, syntheticConfig(dir+"-other"), 0640)
			case "named-acl":
				err = addNamedACL(path)
			case "directory-acl":
				err = addNamedACL(dir)
			case "ancestor-acl":
				err = addNamedACL(base)
			}
			if err != nil {
				t.Fatal("negative control fixture failed")
			}
			if c, err := ReadConfig(path); c != nil || err != ErrConfigAdmission {
				t.Fatal("unsafe control file admitted or variable error")
			}
		})
	}
}

func TestNativeConfigSubstitution(t *testing.T) {
	for _, name := range []string{"before-open-file", "before-open-fifo", "before-read-write", "after-read-mode", "after-read-gid", "after-read-file", "after-read-directory", "after-read-ancestor", "after-read-acl"} {
		t.Run(name, func(t *testing.T) {
			base, path := configFixture(t)
			dir := filepath.Dir(path)
			hit := false
			hook := func(stage string) {
				want := "after-read"
				if strings.HasPrefix(name, "before-open") {
					want = "before-open"
				}
				if name == "before-read-write" {
					want = "before-read"
				}
				if stage != want {
					return
				}
				hit = true
				var err error
				switch name {
				case "before-open-file", "after-read-file":
					if os.Rename(path, path+"-old") != nil {
						t.Fatal("barrier rename failed")
					}
					err = os.WriteFile(path, syntheticConfig(dir), 0640)
					if err == nil {
						err = os.Chown(path, 0, 20003)
					}
					if err == nil {
						err = os.Chmod(path, 0640)
					}
				case "before-open-fifo":
					if os.Remove(path) != nil {
						t.Fatal("barrier remove failed")
					}
					err = syscall.Mkfifo(path, 0640)
				case "before-read-write":
					err = os.WriteFile(path, syntheticConfig(dir), 0640)
				case "after-read-mode":
					err = os.Chmod(path, 0660)
				case "after-read-gid":
					err = os.Chown(path, 0, 20004)
				case "after-read-directory":
					if os.Rename(dir, dir+"-old") != nil {
						t.Fatal("barrier directory rename failed")
					}
					err = os.Mkdir(dir, 0750)
					if err == nil {
						err = os.Chown(dir, 0, 20003)
					}
					if err == nil {
						err = os.Chmod(dir, 0750)
					}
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
					err = os.Mkdir(base, 0755)
				case "after-read-acl":
					err = addNamedACL(path)
				}
				if err != nil {
					t.Fatal("control barrier injection failed")
				}
			}
			if c, err := readConfig(path, hook); c != nil || err != ErrConfigAdmission || !hit {
				t.Fatal("control substitution not rejected")
			}
		})
	}
}

func TestNativeConfigGroupReaders(t *testing.T) {
	_, path := configFixture(t)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("test executable unavailable")
	}
	for _, uid := range []uint32{20001, 20002, 20005} {
		gid := uint32(20003)
		if uid == 20005 {
			gid = 20005
		}
		cmd := exec.Command(binary, "-test.run=^TestNativeConfigReaderChild$", "-test.timeout=10s")
		cmd.Env = []string{"AERVIUM_CONFIG_CHILD_PATH=" + path, "AERVIUM_CONFIG_CHILD_UID=" + fmt.Sprint(uid)}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
		if cmd.Run() != nil {
			t.Fatal("non-root group reader boundary failed")
		}
	}
}

func TestNativeConfigReaderChild(t *testing.T) {
	path := os.Getenv("AERVIUM_CONFIG_CHILD_PATH")
	if path == "" {
		t.Skip("isolated non-root child only")
	}
	want := os.Getenv("AERVIUM_CONFIG_CHILD_UID")
	if os.Getuid() != os.Geteuid() || os.Geteuid() == 0 || fmt.Sprint(os.Geteuid()) != want {
		t.Fatal("child retained privileged identity")
	}
	c, err := ReadConfig(path)
	if want == "20005" {
		if c != nil || err != ErrConfigAdmission {
			t.Fatal("unrelated group read admitted")
		}
		return
	}
	if c == nil || err != nil {
		t.Fatal("operator group cannot read config")
	}
	if f, e := os.OpenFile(path, os.O_WRONLY, 0); e == nil {
		_ = f.Close()
		t.Fatal("operator group can write config")
	}
	if os.Chmod(path, 0600) == nil {
		t.Fatal("operator group can change config mode")
	}
	if os.Remove(path) == nil {
		t.Fatal("operator group can remove config")
	}
	if os.WriteFile(filepath.Join(filepath.Dir(path), "unexpected"), []byte("synthetic"), 0600) == nil {
		t.Fatal("operator group can create control entries")
	}
}

func TestNativeConfigDescriptorCleanup(t *testing.T) {
	_, path := configFixture(t)
	var original syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
		t.Fatal("descriptor limit unavailable")
	}
	limit := original
	limit.Cur = 64
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit) != nil {
		t.Fatal("descriptor limit fixture failed")
	}
	defer func() {
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
			t.Error("descriptor limit cleanup failed")
		}
	}()
	for i := 0; i < 200; i++ {
		if c, err := ReadConfig(path); c == nil || err != nil {
			t.Fatal("positive control descriptor leak")
		}
		if c, err := ReadConfig(filepath.Join(filepath.Dir(path), "missing", "config-v1.json")); c != nil || err != ErrConfigAdmission {
			t.Fatal("negative control descriptor leak")
		}
	}
}

func TestNativeConfigRejectedFilesystem(t *testing.T) {
	if os.Getenv("AERVIUM_CONTROL_REJECT_FS") != "1" {
		t.Skip("isolated unsupported filesystem fixture only")
	}
	_, path := configFixture(t)
	if c, err := ReadConfig(path); c != nil || err != ErrConfigAdmission {
		t.Fatal("unqualified control filesystem admitted")
	}
}
