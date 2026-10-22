// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"unsafe"
)

func databasePlatform() bool {
	release, err := syscall.Sysctl("kern.osrelease")
	return err == nil && (release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p"))
}

// The parent independently retains the configured socket namespace/FS/ACL and
// original server/cluster provenance. This child check is only the preprotocol
// connected Unix stream and cached listener UID; it is no backend liveness proof.
func inspectDatabasePeer(raw net.Conn, address string, uid uint32) error {
	c, ok := raw.(*net.UnixConn)
	if !ok || c == nil || uid == 0 || uid > 2147483647 {
		return errDatabaseAdmission
	}
	r, e := c.SyscallConn()
	if e != nil {
		return errDatabaseAdmission
	}
	good := false
	e = r.Control(func(fd uintptr) {
		if fd > 2147483647 {
			return
		}
		clo, _, ce := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		flags, _, fe := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
		kind, ke := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
		peer, pe := syscall.Getpeername(int(fd))
		a, ok := peer.(*syscall.SockaddrUnix)
		if ce != 0 || clo&syscall.FD_CLOEXEC == 0 || fe != 0 || flags&syscall.O_NONBLOCK == 0 || ke != nil || kind != syscall.SOCK_STREAM || pe != nil || !ok || a.Name != address {
			return
		}
		var b [88]byte
		size := uint32(len(b))
		// #nosec G103 -- Pinned FreeBSD/amd64 SOL_LOCAL=0/LOCAL_PEERCRED=1 xucred-v0, exact 88-byte output and socklen_t, synchronous retained RawConn.Control. See M2-catalog-observer-native-socket.md.
		_, _, se := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 1, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0)
		good = se == 0 && size == uint32(len(b)) && databasePeerUID(b[:], uid)
	})
	if e != nil || !good {
		return errDatabaseAdmission
	}
	return nil
}

func databasePeerUID(b []byte, uid uint32) bool {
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
	return pid > 0 && pid <= 2147483647
}
