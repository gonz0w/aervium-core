// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import "encoding/binary"

// Literal FreeBSD xucred metadata only; native socket custody is separate.
func databasePeerMatches(b []byte, uid, expectedPID uint32) bool {
	if len(b) != 88 || uid == 0 || uid > 2147483647 || binary.LittleEndian.Uint32(b[:4]) != 0 || binary.LittleEndian.Uint32(b[4:8]) != uid {
		return false
	}
	n := int(binary.LittleEndian.Uint16(b[8:10]))
	if n < 1 || n > 16 {
		return false
	}
	for _, i := range []int{10, 11, 76, 77, 78, 79, 84, 85, 86, 87} {
		if b[i] != 0 {
			return false
		}
	}
	for i := 0; i < 16; i++ {
		id := binary.LittleEndian.Uint32(b[12+4*i : 16+4*i])
		if i < n {
			if id > 2147483647 {
				return false
			}
		} else if id != 0 {
			return false
		}
	}
	pid := binary.LittleEndian.Uint32(b[80:84])
	return pid > 0 && pid <= 2147483647 && (expectedPID == 0 || expectedPID == pid)
}
