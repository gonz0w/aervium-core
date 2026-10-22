// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"encoding/binary"
	"math"
)

type nativeProcessIdentity struct {
	process Process
	groups  [16]uint32
	count   uint16
}

// Fixed FreeBSD15.1/amd64 ABI, source-derived and cross-compiled only here.
// https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/user.h
// https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/amd64/include/proc.h
// https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/kern_proc.c
// The target has 8-byte pointers/long/timeval members and 16-byte sigsets.
// PID72; UID triplet168/172/176; real/savedGID180/184; ngroups188;
// effectiveGID=groups[0]192; ki_start timeval336/344; state388; cr_flags588.
// Kernel fill_kinfo_proc_only zeroes layout and includes the effective group
// before supplementary groups. Overflow/capability metadata is refused.
// ki_flag is the kernel's p_flag; only taint and unsafe transition/tracing bits
// are refused, never the whole mutable flag word:
// https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/sys/proc.h
func parseNativeProcess(b []byte, pid, uid, gid uint32) (nativeProcessIdentity, error) {
	if len(b) != 1088 || pid == 0 || pid > math.MaxInt32 || uid == 0 || uid > math.MaxInt32 || gid == 0 || gid > math.MaxInt32 {
		return nativeProcessIdentity{}, ErrBinding
	}
	le := binary.LittleEndian
	// Equal triplets do not excuse set-ID taint. Exec/exit/kill/tracing can
	// precede a change in ki_stat and cannot admit the original live postmaster.
	// P_EXEC records a past exec and is intentionally NOT P_INEXEC.
	const unsafeProcessFlags = uint64(0x00000100 | 0x00000800 | 0x00002000 | 0x00008000 | 0x04000000)
	if le.Uint64(b[368:376])&unsafeProcessFlags != 0 {
		return nativeProcessIdentity{}, ErrBinding
	}
	if le.Uint32(b[:4]) != 1088 || le.Uint32(b[4:8]) != 0 || le.Uint32(b[72:76]) != pid ||
		le.Uint32(b[168:172]) != uid || le.Uint32(b[172:176]) != uid || le.Uint32(b[176:180]) != uid ||
		le.Uint32(b[180:184]) != gid || le.Uint32(b[184:188]) != gid || le.Uint32(b[192:196]) != gid ||
		le.Uint32(b[588:592]) != 0 {
		return nativeProcessIdentity{}, ErrBinding
	}
	// Refuse creation, zombie, stopped and unknown process states. Running,
	// sleeping, interrupt wait and lock wait may vary between checks.
	switch b[388] {
	case 2, 3, 6, 7:
	default:
		return nativeProcessIdentity{}, ErrBinding
	}
	seconds, micros := le.Uint64(b[336:344]), le.Uint64(b[344:352])
	if seconds == 0 || seconds > math.MaxInt64 || micros > 999999 || seconds > (math.MaxUint64-micros)/1000000 {
		return nativeProcessIdentity{}, ErrBinding
	}
	n := le.Uint16(b[188:190])
	if n < 1 || n > 16 {
		return nativeProcessIdentity{}, ErrBinding
	}
	result := nativeProcessIdentity{process: Process{PID: pid, UID: uid, GID: gid, Start: seconds*1000000 + micros}, count: n}
	for i := 0; i < int(n); i++ {
		g := le.Uint32(b[192+i*4 : 196+i*4])
		if g > math.MaxInt32 {
			return nativeProcessIdentity{}, ErrBinding
		}
		result.groups[i] = g
	}
	return result, nil
}
