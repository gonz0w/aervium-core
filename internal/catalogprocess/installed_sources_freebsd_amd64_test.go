// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"syscall"
	"testing"
	"unsafe"
)

// These source/shape tests are cross-COMPILED here, not native measurements.
// Execution of a new guest test binary still needs its separate exact review.
func TestInstalledNativeSourceStatAndACLShape(t *testing.T) {
	if unsafe.Sizeof(sourceACL{}) != 4088 || unsafe.Sizeof(sourceACLEntry{}) != 16 || unsafe.Offsetof(sourceACL{}.entries) != 24 {
		t.Fatal("source ABI shape differs from reviewed keycustody profile")
	}
	s := syscall.Stat_t{Dev: 1, Ino: 2, Uid: 103, Gid: 203, Mode: syscall.S_IFDIR | 0700, Size: 4096, Nlink: 2}
	changed := s
	changed.Size++
	changed.Nlink++
	changed.Mtimespec.Sec++
	changed.Ctimespec.Sec++
	if !sourceSameStat(s, changed, true) || sourceSameStat(s, changed, false) {
		t.Fatal("directory mutation policy or file continuity changed")
	}
	for _, field := range []string{"device", "inode", "uid", "gid", "mode", "flags"} {
		after := s
		switch field {
		case "device":
			after.Dev++
		case "inode":
			after.Ino++
		case "uid":
			after.Uid++
		case "gid":
			after.Gid++
		case "mode":
			after.Mode ^= 1
		case "flags":
			after.Flags = 1
		}
		if sourceSameStat(s, after, true) {
			t.Fatal("directory identity/security fault ignored")
		}
	}
	a := sourceACL{max: 254, count: 3}
	for i, tag := range [3]uint32{1, 4, 0x40} {
		a.entries[i] = sourceACLEntry{tag: tag, id: ^uint32(0), perm: 0x40 | 0x200 | 0x1000 | 0x8000, typ: 0x100}
	}
	for profile := 0; profile < 6; profile++ {
		v := a
		if profile == 4 {
			v.entries[1].perm |= 0x8
		}
		if profile == 5 {
			v.entries[1].perm |= 0x9
		}
		if !sourceACLAdmit(v, profile) {
			t.Fatal("bounded ACL shape rejected")
		}
		for _, fault := range []string{"named", "inherit", "deny", "mutation", "spare", "extra-entry"} {
			bad := v
			switch fault {
			case "named":
				bad.entries[1].id = 123
			case "inherit":
				bad.entries[1].flags = 1
			case "deny":
				bad.entries[1].typ = 0x200
			case "mutation":
				bad.entries[2].perm |= 0x10
			case "spare":
				bad.spare[0] = 1
			case "extra-entry":
				bad.count = 4
			}
			if sourceACLAdmit(bad, profile) {
				t.Fatal("unknown/mutating ACL shape admitted")
			}
		}
	}
}

func TestInstalledNativeSourceRejectsAbsentContextBeforeSyscall(t *testing.T) {
	if s, e := newNativeInstalledSources(context.Background(), "", ""); e == nil || s != nil {
		t.Fatal("unbounded native acquisition accepted")
	}
}
