// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

// The existing socket profile permits the configured group to traverse/read/
// write the socket, but grants no data access to other principals. Same fixed
// FreeBSD15.1 NFSv4 ACL representation as authentication source admission.
func nativeSourceSocketACLSafe(a authenticationACL) bool {
	if a.max != 254 || a.count != 3 || a.spare != ([4]int32{}) {
		return false
	}
	const all = uint32(0xffff &^ 0x6)
	const metadata = uint32(0x40 | 0x200 | 0x1000 | 0x8000)
	for i, tag := range [3]uint32{1, 4, 0x40} {
		e := a.entries[i]
		if e.tag != tag || e.id != ^uint32(0) || e.typ != 0x100 || e.flags != 0 || e.perm & ^all != 0 {
			return false
		}
		if i == 1 && (e.perm & ^(metadata|0x39) != 0 || e.perm&0x39 != 0x39) || i == 2 && e.perm & ^metadata != 0 {
			return false
		}
	}
	return true
}
