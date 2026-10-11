// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"bytes"
	"fmt"
	"os"
	"syscall"
	"testing"
)

// Root mutation is restricted to retained ancestors in a marker-guarded VM.
// The unchanged non-root worker proves rejection and terminal cleanup.
func TestNativeIdentityOwnerAncestor(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native ancestor fixture binary missing")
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
			for _, ancestor := range []struct{ name, path string }{
				{"root", "/"}, {"etc", "/etc"}, {"usr", "/usr"}, {"bin", "/usr/bin"},
			} {
				for _, fault := range []string{"uid", "gid", "mode"} {
					for _, point := range points {
						t.Run(ancestor.name+"/"+fault+"/"+point, func(t *testing.T) {
							fixture := nativeOwnerAncestorFixture(t, ancestor.path, fault)
							nativeOwnerSourceWorker(t, binary, role.name, point, role.uid, role.gid, fixture.mutate, fixture.restore)
						})
					}
				}
			}
		})
	}
}

type nativeAncestorLeaf struct {
	path     string
	info     os.FileInfo
	original []byte
}

type nativeAncestorFixture struct {
	path, fault string
	info        os.FileInfo
	leaves      []nativeAncestorLeaf
	dirty       bool
}

func nativeOwnerAncestorFixture(t *testing.T, path, fault string) *nativeAncestorFixture {
	t.Helper()
	f := &nativeAncestorFixture{path: path, fault: fault}
	var err error
	f.info, err = os.Lstat(path)
	if err != nil || !f.info.IsDir() || f.info.Mode().Perm()&0020 != 0 || f.info.Mode() != os.ModeDir|f.info.Mode().Perm() {
		t.Fatal("ancestor fixture original profile invalid")
	}
	stat, ok := f.info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 {
		t.Fatal("ancestor fixture original ownership invalid")
	}
	for _, leafPath := range []string{"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/pwd.db", "/usr/bin/getent"} {
		leaf := nativeAncestorLeaf{path: leafPath}
		leaf.info, err = os.Lstat(leafPath)
		if err != nil || !leaf.info.Mode().IsRegular() || leaf.info.Size() < 1 || leaf.info.Size() > maxIdentityBinaryBytes {
			t.Fatal("ancestor fixture leaf profile invalid")
		}
		leaf.original, err = nativeEdgeBytes(leafPath)
		if err != nil || int64(len(leaf.original)) != leaf.info.Size() {
			t.Fatal("ancestor fixture leaf unavailable")
		}
		f.leaves = append(f.leaves, leaf)
	}
	t.Cleanup(func() {
		if f.restore() != nil {
			t.Fatal("ancestor fixture restoration failed")
		}
	})
	return f
}

// Metadata operations also change ctime and may update ACL representations.
// They qualify ancestor faults without independently isolating a predicate.
func (f *nativeAncestorFixture) mutate() error {
	f.dirty = true
	uid, gid, mode := uint32(0), uint32(0), f.info.Mode().Perm()
	var err error
	switch f.fault {
	case "uid":
		uid = 41003
		err = os.Chown(f.path, int(uid), 0)
	case "gid":
		gid = 41301
		err = os.Chown(f.path, 0, int(gid))
	case "mode":
		mode |= 0020
		err = os.Chmod(f.path, mode)
	default:
		return errIdentityOwner
	}
	if err != nil {
		return errIdentityOwner
	}
	return f.check(uid, gid, mode)
}

func (f *nativeAncestorFixture) check(uid, gid uint32, mode os.FileMode) error {
	info, err := os.Lstat(f.path)
	if err != nil || !os.SameFile(info, f.info) || info.Mode() != os.ModeDir|mode || info.Size() != f.info.Size() {
		return errIdentityOwner
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid || stat.Gid != gid {
		return errIdentityOwner
	}
	for _, leaf := range f.leaves {
		info, err := os.Lstat(leaf.path)
		if err != nil || !os.SameFile(info, leaf.info) || info.Mode() != leaf.info.Mode() || info.Size() != leaf.info.Size() {
			return errIdentityOwner
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		original, originalOK := leaf.info.Sys().(*syscall.Stat_t)
		if !ok || !originalOK || stat.Uid != original.Uid || stat.Gid != original.Gid || stat.Nlink != original.Nlink {
			return errIdentityOwner
		}
		b, err := nativeEdgeBytes(leaf.path)
		if err != nil || !bytes.Equal(b, leaf.original) {
			return errIdentityOwner
		}
	}
	return nil
}

func (f *nativeAncestorFixture) restore() error {
	if f.dirty {
		if os.Chown(f.path, 0, 0) != nil || os.Chmod(f.path, f.info.Mode().Perm()) != nil {
			return errIdentityOwner
		}
		f.dirty = false
	}
	return f.check(0, 0, f.info.Mode().Perm())
}
