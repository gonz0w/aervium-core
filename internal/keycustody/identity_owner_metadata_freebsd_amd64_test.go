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

// Only the marker-guarded disposable root parent changes source metadata.
// Admission and terminal assertions reuse the separate non-root barrier worker.
func TestNativeIdentityOwnerMetadata(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native metadata fixture binary missing")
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
				for _, fault := range []string{"uid", "gid", "mode"} {
					for _, point := range points {
						t.Run(source.name+"/"+fault+"/"+point, func(t *testing.T) {
							fixture := nativeOwnerMetadataFixture(t, source.path, fault)
							nativeOwnerSourceWorker(t, binary, role.name, point, role.uid, role.gid, fixture.mutate, fixture.restore)
						})
					}
				}
			}
		})
	}
}

type nativeMetadataFixture struct {
	path, fault string
	original    []byte
	info        os.FileInfo
	dirty       bool
}

func nativeOwnerMetadataFixture(t *testing.T, path, fault string) *nativeMetadataFixture {
	t.Helper()
	f := &nativeMetadataFixture{path: path, fault: fault}
	var err error
	f.info, err = os.Lstat(path)
	if err != nil || !f.info.Mode().IsRegular() || f.info.Size() < 1 || f.info.Size() > maxIdentityBinaryBytes {
		t.Fatal("metadata fixture original profile invalid")
	}
	stat, ok := f.info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || f.info.Mode().Perm()&0020 != 0 {
		t.Fatal("metadata fixture original ownership or mode invalid")
	}
	f.original, err = nativeEdgeBytes(path)
	if err != nil || int64(len(f.original)) != f.info.Size() {
		t.Fatal("metadata fixture original unavailable")
	}
	t.Cleanup(func() {
		if f.restore() != nil {
			t.Fatal("metadata fixture restoration failed")
		}
	})
	return f
}

// Metadata operations also change ctime and may update ACL mode entries.
// These cases do not independently isolate each detection predicate.
func (f *nativeMetadataFixture) mutate() error {
	f.dirty = true // Cleanup restores even a partially failed mutation.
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

func (f *nativeMetadataFixture) check(uid, gid uint32, mode os.FileMode) error {
	info, err := os.Lstat(f.path)
	if err != nil || !os.SameFile(info, f.info) || !info.Mode().IsRegular() || info.Mode().Perm() != mode {
		return errIdentityOwner
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid || stat.Gid != gid {
		return errIdentityOwner
	}
	b, err := nativeEdgeBytes(f.path)
	if err != nil || !bytes.Equal(b, f.original) {
		return errIdentityOwner
	}
	return nil
}

func (f *nativeMetadataFixture) restore() error {
	if f.dirty {
		if os.Chown(f.path, 0, 0) != nil || os.Chmod(f.path, f.info.Mode().Perm()) != nil {
			return errIdentityOwner
		}
		f.dirty = false
	}
	return f.check(0, 0, f.info.Mode().Perm())
}
