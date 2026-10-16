// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"net"
	"os"
	"sync"
	"syscall"
)

type nativeInheritedPacket struct {
	original *os.File
	conn     *net.UnixConn
	extra    net.Conn
	closed   bool
}

func (*nativeInheritedPacket) String() string     { return "[native inherited packet redacted]" }
func (n *nativeInheritedPacket) GoString() string { return n.String() }

var nativeInheritedEntry struct {
	sync.Mutex
	consumed bool
}

// Low-level fd-3 adoption, not installed source/parent/entry authority. No
// installed command calls this constructor. It never selects a caller FD and
// may be attempted only once in an actual child process, even after failure.
func adoptNativeInheritedPacket(ctx context.Context) (*inheritedPacket, error) {
	if !inheritedPacketContext(ctx) {
		return nil, errClient
	}
	nativeInheritedEntry.Lock()
	if nativeInheritedEntry.consumed {
		nativeInheritedEntry.Unlock()
		return nil, errClient
	}
	nativeInheritedEntry.consumed = true
	nativeInheritedEntry.Unlock()
	return newInheritedPacket(ctx, inheritedPacketOps{
		adopt: func() (inheritedPacketHandle, error) { return &nativeInheritedPacket{}, nil },
		mark:  packetMarkFD, closeFD: syscall.Close,
	})
}
func (n *nativeInheritedPacket) mark() error {
	// Mark the inherited original before constructing wrappers or any child.
	if packetMarkFD(3) != nil {
		return errClient
	}
	n.original = os.NewFile(3, "catalog-inherited-packet")
	if n.original == nil {
		return errCleanup
	}
	return nil
}
func inheritedNativeFD(fd int) bool {
	if fd < 3 || fd > 2147483647 {
		return false
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return false
	}
	get := func(command int) (uintptr, syscall.Errno) {
		v, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(command), 0)
		return v, e
	}
	flags, e := get(syscall.F_GETFD)
	status, se := get(syscall.F_GETFL)
	typ, te := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	creds, ce := syscall.GetsockoptInt(fd, 0, packetLocalCredentialsPersistent)
	if e != 0 || se != 0 || flags&syscall.FD_CLOEXEC == 0 || status&syscall.O_NONBLOCK == 0 || te != nil || typ != syscall.SOCK_SEQPACKET || ce != nil || creds != 1 {
		return false
	}
	local, le := syscall.Getsockname(fd)
	peer, pe := syscall.Getpeername(fd)
	l, lok := local.(*syscall.SockaddrUnix)
	r, rok := peer.(*syscall.SockaddrUnix)
	return le == nil && pe == nil && lok && rok && l.Name == "" && r.Name == ""
}
func (n *nativeInheritedPacket) inspect() error {
	if !n.closed && (n.original == nil || !inheritedNativeFD(3)) {
		return errClient
	}
	if n.conn == nil {
		if n.closed {
			return errClient
		}
		return nil
	}
	raw, e := n.conn.SyscallConn()
	if e != nil {
		return errClient
	}
	ok := false
	if raw.Control(func(fd uintptr) {
		if fd <= 2147483647 {
			ok = inheritedNativeFD(int(fd))
		}
	}) != nil || !ok {
		return errClient
	}
	return nil
}
func (n *nativeInheritedPacket) wrap() (packetIO, error) {
	if n.original == nil || n.closed || n.conn != nil || n.extra != nil {
		return nil, errClient
	}
	c, e := net.FileConn(n.original)
	if c == nil {
		return nil, errCleanup
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		n.extra = c // retain a surprising partial duplicate for actual close
		return nil, errCleanup
	}
	n.conn = u
	return &nativePacketIO{u}, e
}
func (n *nativeInheritedPacket) close() error {
	if n.closed {
		return errCleanup // the lifetime records and never repeats this callback
	}
	n.closed = true
	ok := true
	if n.original != nil {
		ok = n.original.Close() == nil
	} else {
		// Adoption owns fixed fd3 even if marking failed before os.NewFile.
		ok = syscall.Close(3) == nil
	}
	if n.extra != nil && n.extra.Close() != nil {
		ok = false
	}
	if !ok {
		return errCleanup
	}
	return nil
}
