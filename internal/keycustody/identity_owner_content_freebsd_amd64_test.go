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

// The marker-guarded root parent writes only fixed public sources in a VM.
// The unchanged separate non-root worker proves rejection and terminal cleanup.
func TestNativeIdentityOwnerContent(t *testing.T) {
	if os.Getenv("AERVIUM_LIBC_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("disposable installed identity fixture only")
	}
	marker, err := os.ReadFile("/aervium-installed-helper-tests/fixture")
	if err != nil || string(marker) != "disposable-aervium-installed-identity-v1\n" {
		t.Fatal("disposable owner fixture marker missing")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("native content fixture binary missing")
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
				for _, point := range points {
					t.Run(source.name+"/"+point, func(t *testing.T) {
						fixture := nativeOwnerContentFixture(t, source.path)
						nativeOwnerSourceWorker(t, binary, role.name, point, role.uid, role.gid, fixture.mutate, fixture.restore)
					})
				}
			}
		})
	}
}

type nativeContentFixture struct {
	path     string
	original []byte
	info     os.FileInfo
	dirty    bool
}

func nativeOwnerContentFixture(t *testing.T, path string) *nativeContentFixture {
	t.Helper()
	f := &nativeContentFixture{path: path}
	var err error
	f.info, err = os.Lstat(path)
	if err != nil || !f.info.Mode().IsRegular() || f.info.Size() < 1 || f.info.Size() > maxIdentityBinaryBytes {
		t.Fatal("content fixture original profile invalid")
	}
	stat, ok := f.info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 {
		t.Fatal("content fixture original ownership invalid")
	}
	f.original, err = nativeEdgeBytes(path)
	if err != nil || int64(len(f.original)) != f.info.Size() {
		t.Fatal("content fixture original unavailable")
	}
	t.Cleanup(func() {
		if f.restore() != nil {
			t.Fatal("content fixture restoration failed")
		}
	})
	return f
}

// Never hold a writable helper descriptor across execution. Writes occur only
// at a worker barrier, after every preceding getent has confirmed reaped.
func (f *nativeContentFixture) write(value byte) error {
	file, err := os.OpenFile(f.path, os.O_WRONLY, 0) // #nosec G304 -- fixed disposable-VM source paths only.
	if err != nil {
		return errIdentityOwner
	}
	info, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, f.info) {
		_ = file.Close()
		return errIdentityOwner
	}
	n, writeErr := file.WriteAt([]byte{value}, f.info.Size()-1)
	syncErr, closeErr := file.Sync(), file.Close()
	if n != 1 || writeErr != nil || syncErr != nil || closeErr != nil {
		return errIdentityOwner
	}
	return nil
}

func (f *nativeContentFixture) mutate() error {
	f.dirty = true // Restore even a partially failed write before leaving the VM case.
	if f.write(f.original[len(f.original)-1]^1) != nil {
		return errIdentityOwner
	}
	return f.check(true)
}

// Writes also change mtime/ctime. This proves an actual content fault, not
// independent isolation of a hash predicate; product pwd.db remains metadata-only.
func (f *nativeContentFixture) check(mutated bool) error {
	info, err := os.Lstat(f.path)
	if err != nil || !os.SameFile(info, f.info) || info.Mode() != f.info.Mode() || info.Size() != f.info.Size() {
		return errIdentityOwner
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 {
		return errIdentityOwner
	}
	b, err := nativeEdgeBytes(f.path)
	if err != nil || len(b) != len(f.original) {
		return errIdentityOwner
	}
	last := len(b) - 1
	want := f.original[last]
	if mutated {
		want ^= 1
	}
	if !bytes.Equal(b[:last], f.original[:last]) || b[last] != want {
		return errIdentityOwner
	}
	return nil
}

func (f *nativeContentFixture) restore() error {
	if f.dirty {
		if f.write(f.original[len(f.original)-1]) != nil {
			return errIdentityOwner
		}
		f.dirty = false
	}
	return f.check(false)
}
