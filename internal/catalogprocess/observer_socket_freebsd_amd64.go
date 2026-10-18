// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"net"
	"strings"
	"syscall"
	"unsafe"
)

const observerSocketPathOnly = 0x00400000
const observerSocketDirectory = "/var/run/aervium-schema-fixture"

type nativeObserverSocketSources struct {
	ctx    context.Context
	target installedTarget
	nodes  []nativeSourceNode
	closed bool
	err    error
}

func (*nativeObserverSocketSources) String() string {
	return "[native observer socket sources redacted]"
}
func (p *nativeObserverSocketSources) GoString() string { return p.String() }
func (h *nativeObserverSocketSources) inspect(n *nativeSourceNode) bool {
	if !liveContext(h.ctx) || !sourceFDCloseExec(n.fd) || syscall.Fstat(n.fd, &n.stat) != nil || n.stat.Flags != 0 {
		return false
	}
	s := n.stat
	profile := 0
	if n.leaf {
		flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(n.fd), syscall.F_GETFL, 0)
		t := h.target.socket
		if e != 0 || flags&observerSocketPathOnly == 0 || s.Mode&syscall.S_IFMT != syscall.S_IFSOCK || int64(s.Uid) != t.uid || int64(s.Gid) != t.gid || s.Mode&07777 != 0770 || uint64(s.Dev) > 9223372036854775807 || s.Ino > 9223372036854775807 || int64(s.Dev) != t.device || int64(s.Ino) != t.inode {
			return false
		}
		profile = 6
	} else if n.path == observerSocketDirectory {
		if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || int64(s.Uid) != h.target.server.uid || int64(s.Gid) != h.target.socket.gid || s.Mode&07777 != 0750 {
			return false
		}
		profile = 5
	} else if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Uid != 0 || s.Gid != 0 || s.Mode&07022 != 0 {
		return false
	}
	return sourceInspectFS(n, profile)
}
func holdNativeObserverSocket(ctx context.Context, target installedTarget) (observerSocketSources, error) {
	h := &nativeObserverSocketSources{ctx: ctx, target: target}
	if !inheritedPacketContext(ctx) || !observerSocketTarget(target) {
		return h, errInstalled
	}
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return h, errInstalled
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return h, errInstalled
	}
	h.nodes = append(h.nodes, nativeSourceNode{fd: fd, owned: true, path: "/"})
	if !h.inspect(&h.nodes[0]) {
		return h, errInstalled
	}
	path := ""
	parts := strings.Split(strings.TrimPrefix(installedSocket, "/"), "/")
	for i, name := range parts {
		parent := h.nodes[len(h.nodes)-1]
		var before syscall.Stat_t
		if !liveContext(ctx) || syscall.Fstatat(parent.fd, name, &before, sourceNoFollowStat) != nil {
			return h, errInstalled
		}
		leaf := i == len(parts)-1
		flags := syscall.O_RDONLY | syscall.O_DIRECTORY
		if leaf {
			flags = observerSocketPathOnly
		}
		fd, e = sourceOpenAt(parent.fd, name, flags, 0)
		if e != nil {
			return h, errInstalled
		}
		path += "/" + name
		h.nodes = append(h.nodes, nativeSourceNode{fd: fd, owned: true, path: path, name: name, leaf: leaf})
		n := &h.nodes[len(h.nodes)-1]
		if !h.inspect(n) || !sourceSameStat(before, n.stat, true) {
			return h, errInstalled
		}
	}
	return h, h.guard()
}
func (h *nativeObserverSocketSources) guard() error {
	if h.closed || len(h.nodes) != 5 || !liveContext(h.ctx) {
		return errInstalled
	}
	for i, before := range h.nodes {
		after := nativeSourceNode{fd: before.fd, path: before.path, name: before.name, leaf: before.leaf}
		if !h.inspect(&after) || !sourceSameStat(before.stat, after.stat, true) || !sourceSameFS(before.fs, after.fs) || before.acl != after.acl {
			return errInstalled
		}
		if i > 0 {
			var edge syscall.Stat_t
			if syscall.Fstatat(h.nodes[i-1].fd, before.name, &edge, sourceNoFollowStat) != nil || !sourceSameStat(edge, before.stat, true) {
				return errInstalled
			}
		}
	}
	return nil
}
func (h *nativeObserverSocketSources) close() error {
	if h.closed {
		return h.err
	}
	h.closed = true
	for i := len(h.nodes) - 1; i >= 0; i-- {
		if h.nodes[i].owned {
			h.nodes[i].owned = false
			if syscall.Close(h.nodes[i].fd) != nil {
				h.err = errCleanup
			}
		}
	}
	return h.err
}
func inspectNativeObserverSocket(c net.Conn, target installedTarget) error {
	conn, ok := c.(*net.UnixConn)
	if !ok || conn == nil || !observerSocketTarget(target) {
		return errInstalled
	}
	raw, e := conn.SyscallConn()
	if e != nil {
		return errInstalled
	}
	good := false
	e = raw.Control(func(fd uintptr) {
		if fd > 2147483647 || !sourceFDCloseExec(int(fd)) {
			return
		}
		flags, _, fe := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
		typ, te := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
		peer, pe := syscall.Getpeername(int(fd))
		addr, valid := peer.(*syscall.SockaddrUnix)
		if fe != 0 || flags&syscall.O_NONBLOCK == 0 || te != nil || typ != syscall.SOCK_STREAM || pe != nil || !valid || addr.Name != installedSocket {
			return
		}
		var b [88]byte
		size := uint32(len(b))
		// #nosec G103 -- pinned FreeBSD/amd64 SOL_LOCAL=0/LOCAL_PEERCRED=1 xucred-v0, fixed 88-byte output and socklen_t; synchronous syscall within retained RawConn.Control. See M2-catalog-observer-native-socket.md.
		_, _, se := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 1, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0)
		good = se == 0 && size == uint32(len(b)) && observerSocketPeer(b[:], target.server)
	})
	if e != nil || !good {
		return errInstalled
	}
	return nil
}

// Fixed private native composition only, with no installed caller/dispatch.
func newNativeObserverSocket(ctx context.Context, target installedTarget) (*observerSocket, error) {
	return newObserverSocket(ctx, target, observerSocketOps{hold: holdNativeObserverSocket, dial: func(work context.Context) (net.Conn, error) {
		d := net.Dialer{}
		return d.DialContext(work, "unix", "/var/run/aervium-schema-fixture/.s.PGSQL.55434")
	}, inspect: inspectNativeObserverSocket})
}
