// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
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
func inspectDatabasePeer(raw net.Conn, address string, uid, pid uint32) error {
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
		good = se == 0 && size == uint32(len(b)) && databasePeerMatches(b[:], uid, pid)
	})
	if e != nil || !good {
		return errDatabaseAdmission
	}
	return nil
}
