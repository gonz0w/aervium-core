// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"testing"
	"unsafe"
)

func TestAuthenticationSourceFilesystemAndACLRefusals(t *testing.T) {
	ufs, zfs := [16]int8{'u', 'f', 's'}, [16]int8{'z', 'f', 's'}
	if authenticationFSProfile(0x20140518, 0x1000, ufs) != 1 || authenticationFSProfile(0x20140518, 0x1010, zfs) != 2 {
		t.Fatal("admitted local FS profile refused")
	}
	for _, v := range []struct {
		version uint32
		flags   uint64
		name    [16]int8
	}{
		{0, 0x1000, ufs}, {0x20140518, 0, ufs}, {0x20140518, 0x1020, ufs}, {0x20140518, 0x08001000, ufs}, {0x20140518, 0x1010, ufs},
		{0x20140518, 0x1000, zfs}, {0x20140518, 0x08001010, zfs}, {0x20140518, 0x1010, [16]int8{'n', 'f', 's'}},
	} {
		if authenticationFSProfile(v.version, v.flags, v.name) != 0 {
			t.Fatal("unsupported FS/mount/ACL mode accepted")
		}
	}
	a := authenticationACL{max: 254, count: 3}
	for i, tag := range []uint32{1, 4, 0x40} {
		a.entries[i] = authenticationACLEntry{tag: tag, id: ^uint32(0), typ: 0x100, perm: 0x9240}
	}
	a.entries[0].perm = 0xfff9
	if !authenticationACLSafe(a, true) || !authenticationACLSafe(a, false) {
		t.Fatal("conservative ordered metadata ACL refused")
	}
	for _, which := range []string{"count", "capacity", "spare", "tag", "qualifier", "deny", "inherit", "unknown-bit", "group-write", "everyone-write", "private-read", "private-search"} {
		t.Run(which, func(t *testing.T) {
			b := a
			switch which {
			case "count":
				b.count = 4
			case "capacity":
				b.max = 253
			case "spare":
				b.spare[0] = 1
			case "tag":
				b.entries[1].tag = 1
			case "qualifier":
				b.entries[1].id = 0
			case "deny":
				b.entries[1].typ = 0x200
			case "inherit":
				b.entries[1].flags = 1
			case "unknown-bit":
				b.entries[0].perm |= 1 << 31
			case "group-write":
				b.entries[1].perm |= 0x10
			case "everyone-write":
				b.entries[2].perm |= 0x10
			case "private-read":
				b.entries[1].perm |= 0x8
			case "private-search":
				b.entries[2].perm |= 1
			}
			if authenticationACLSafe(b, true) {
				t.Fatal("unsafe source ACL accepted")
			}
		})
	}
	a.entries[1].perm |= 0x9
	if !authenticationACLSafe(a, false) || authenticationACLSafe(a, true) {
		t.Fatal("ancestor and private object data rights confused")
	}
}

func TestAuthenticationSourceFixedACLLayout(t *testing.T) {
	// Compile this test for FreeBSD/amd64 too. This checks the Go representation
	// only; comparison with installed headers and actual native calls is pending.
	var a authenticationACL
	var e authenticationACLEntry
	if unsafe.Sizeof(a) != 4088 || unsafe.Sizeof(e) != 16 || unsafe.Offsetof(a.entries) != 24 || unsafe.Offsetof(e.typ) != 12 || unsafe.Offsetof(e.flags) != 14 {
		t.Fatal("fixed ACL representation changed")
	}
}
