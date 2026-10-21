// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

// Fixed FreeBSD15.1 ACL representation and conservative source policy. Pure
// comparisons do not inspect a filesystem or establish native qualification.
type authenticationACLEntry struct {
	tag, id, perm uint32
	typ, flags    uint16
}
type authenticationACL struct {
	max, count uint32
	spare      [4]int32
	entries    [254]authenticationACLEntry
}

func authenticationACLSafe(a authenticationACL, private bool) bool {
	if a.max != 254 || a.count != 3 || a.spare != ([4]int32{}) {
		return false
	}
	const metadata = uint32(0x40 | 0x200 | 0x1000 | 0x8000)
	for i, tag := range [3]uint32{1, 4, 0x40} {
		e := a.entries[i]
		if e.tag != tag || e.id != ^uint32(0) || e.typ != 0x100 || e.flags != 0 || e.perm & ^uint32(0xffff&^0x6) != 0 {
			return false
		}
		allowed := metadata
		if !private {
			allowed |= 0x9
		}
		if i > 0 && e.perm & ^allowed != 0 {
			return false
		}
	}
	return true
}

func authenticationFSProfile(version uint32, flags uint64, name [16]int8) int {
	if version != 0x20140518 || flags&0x1000 == 0 || flags&0x20 != 0 {
		return 0
	}
	switch name {
	case [16]int8{'u', 'f', 's'}:
		if flags&(0x08000000|0x10) == 0 {
			return 1
		}
	case [16]int8{'z', 'f', 's'}:
		if flags&0x10 != 0 && flags&0x08000000 == 0 {
			return 2
		}
	}
	return 0
}
