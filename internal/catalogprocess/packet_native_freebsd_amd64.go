// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// Source-derived constants absent from syscall's frozen generated API. Their
// native ABI and behavior are not admitted by compilation or host fixtures.
const packetLocalCredentialsPersistent = 3

type nativePacketIO struct{ conn *net.UnixConn }

func (n *nativePacketIO) receive(b, o []byte) (count, control, flags int, err error) {
	// Go's FreeBSD ReadMsgUnix requests flags=0 and applies CLOEXEC afterward.
	// Use the owned descriptor's poll-aware RawConn with atomic kernel CLOEXEC.
	raw, e := n.conn.SyscallConn()
	if e != nil {
		return 0, 0, 0, errClient
	}
	var receiveErr error
	e = raw.Read(func(fd uintptr) bool {
		if fd > 2147483647 {
			receiveErr = errClient
			return true
		}
		count, control, flags, _, receiveErr = syscall.Recvmsg(int(fd), b, o, syscall.MSG_CMSG_CLOEXEC)
		return packetPollComplete(count, control, receiveErr == syscall.EAGAIN || receiveErr == syscall.EWOULDBLOCK)
	})
	if e != nil {
		return count, control, flags, e
	}
	normalized, profileErr := packetReceivedFlags(flags, receiveErr != nil)
	if profileErr != nil {
		return count, control, flags, profileErr
	}
	return count, control, normalized, receiveErr
}
func (n *nativePacketIO) send(b []byte) (count int, err error) {
	// One sendmsg is one record. Conn.Write's stream completion loop could hide
	// a partial write and split a packet; partial progress is terminal here.
	raw, e := n.conn.SyscallConn()
	if e != nil {
		return 0, errClient
	}
	var sendErr error
	e = raw.Write(func(fd uintptr) bool {
		if fd > 2147483647 {
			sendErr = errClient
			return true
		}
		count, sendErr = syscall.SendmsgN(int(fd), b, nil, nil, syscall.MSG_EOR)
		return packetPollComplete(count, 0, sendErr == syscall.EAGAIN || sendErr == syscall.EWOULDBLOCK)
	})
	if e != nil {
		return count, e
	}
	return count, sendErr
}
func (n *nativePacketIO) deadline(d time.Time) error { return n.conn.SetDeadline(d) }
func (n *nativePacketIO) shutdownWrite() error       { return n.conn.CloseWrite() }
func (n *nativePacketIO) close() error               { return n.conn.Close() }
func packetMarkFD(fd int) error {
	_, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, syscall.FD_CLOEXEC)
	if e != 0 {
		return e
	}
	v, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if e != 0 {
		return e
	}
	if v&syscall.FD_CLOEXEC == 0 {
		return errCleanup
	}
	return nil
}

type nativePacketPair struct {
	originalFD                 [2]int
	originalOwned              [2]bool
	originalClose              [2]packetOriginalClose
	mu                         sync.Mutex
	original                   [2]*os.File
	connections                [2]*net.UnixConn
	endpoints                  [2]*packetEndpoint
	ctx                        context.Context
	uncertain, closing, failed bool
	once                       sync.Once
	err                        error
}

var nativePacketRoots = struct {
	sync.Mutex
	held map[*nativePacketPair]struct{}
}{held: make(map[*nativePacketPair]struct{})}

func (*nativePacketPair) String() string     { return "[native packet pair redacted]" }
func (p *nativePacketPair) GoString() string { return p.String() }

// Low-level private acquisition, NEVER native launch authority. Keep the child
// original available until a future separately owned Start completes. Expected
// process identities are deliberately NOT required before that process exists.
// No installed executable calls this constructor. The outer caller must own
// pending acquisition/Start and independent teardown, as required by FC01/11.
func acquireNativePacketPair(ctx context.Context) (*nativePacketPair, error) {
	if !liveContext(ctx) {
		return nil, errClient
	}
	if d, _ := ctx.Deadline(); time.Until(d) > 5*time.Second {
		return nil, errClient
	}
	p := &nativePacketPair{ctx: ctx}
	nativePacketRoots.Lock()
	// Owner route remains held while the single observer route is acquired.
	// This local cap is not permission to retry or cross fixture leases.
	if len(nativePacketRoots.held) >= 2 {
		nativePacketRoots.Unlock()
		return nil, errCleanup
	}
	nativePacketRoots.held[p] = struct{}{}
	nativePacketRoots.Unlock()
	fail := func() (*nativePacketPair, error) { p.failed = true; _ = p.close(); return p, errCleanup }
	fds, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if e != nil {
		return fail()
	}
	p.originalFD = fds
	p.originalOwned = [2]bool{true, true}
	for i, fd := range fds {
		p.original[i] = os.NewFile(uintptr(fd), "catalog-packet")
	}
	for i, fd := range fds {
		if p.original[i] == nil || ctx.Err() != nil || syscall.CmsgLen(0) != packetCmsgHeader || syscall.SOL_SOCKET != packetSocketLevel || syscall.SCM_RIGHTS != packetRights || syscall.MSG_EOR != packetEOR || syscall.MSG_TRUNC != packetTrunc || syscall.MSG_CTRUNC != packetControlTrunc {
			return fail()
		}
		if packetMarkFD(fd) != nil || syscall.SetsockoptInt(fd, 0, packetLocalCredentialsPersistent, 1) != nil {
			return fail()
		}
		v, e := syscall.GetsockoptInt(fd, 0, packetLocalCredentialsPersistent)
		if e != nil || v != 1 {
			return fail()
		}
	}
	if ctx.Err() != nil {
		return fail()
	}
	return p, nil
}

// Wrap an owned original only after the caller can supply an independently
// captured, retained sender profile. The caller's metadata itself is NOT proof.
// FileConn duplicates; preserve the original for explicitly joined launch
// handoff/closure. Neither wrapper nor nil return admits a held process route.
func (p *nativePacketPair) wrap(index int, identity bridgeIdentity) (*packetEndpoint, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.closing || index < 0 || index > 1 || !identity.valid() || !liveContext(p.ctx) || p.original[index] == nil || p.connections[index] != nil {
		p.failed = true
		return nil, errClient
	}
	c, e := net.FileConn(p.original[index])
	if c != nil {
		if u, ok := c.(*net.UnixConn); ok {
			p.connections[index] = u
		} else {
			if c.Close() != nil {
				p.uncertain = true
			}
			p.failed = true
			return nil, errCleanup
		}
	}
	if e != nil || p.connections[index] == nil {
		p.uncertain = true
		p.failed = true
		return nil, errCleanup
	} // an initiated duplicate is not an assumed clean nil
	p.endpoints[index], e = ownPacketEndpoint(p.ctx, &nativePacketIO{p.connections[index]}, identity, packetMarkFD, syscall.Close)
	if e != nil {
		p.failed = true
		return p.endpoints[index], errCleanup
	}
	return p.endpoints[index], nil
}

// Caller invokes only after recording the independently joined Start/handoff
// result; this local close cannot establish child exit, EOF or process cleanup.
func (p *nativePacketPair) closeOriginal(index int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.closing || index < 0 || index > 1 || p.original[index] == nil {
		p.failed = true
		return errCleanup
	}
	// Relinquish the pending CLOSE obligation before the callback. A failed
	// attempt keeps its reference/uncertainty but may never close a reused FD.
	p.originalOwned[index] = false
	if p.originalClose[index].run(p.original[index].Close) != nil {
		p.failed = true
		p.uncertain = true
		return errCleanup
	}
	p.original[index] = nil
	p.originalOwned[index] = false
	return nil
}
func (p *nativePacketPair) close() error {
	p.once.Do(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closing = true
		if p.failed {
			p.err = errCleanup
		}
		for _, endpoint := range p.endpoints {
			if endpoint != nil {
				endpoint.closeRaw()
			}
		}
		for i := range p.original {
			if p.endpoints[i] != nil {
				if p.endpoints[i].close() != nil {
					p.err = errCleanup
				}
				p.endpoints[i].mu.Lock()
				p.uncertain = p.uncertain || p.endpoints[i].uncertain
				p.endpoints[i].mu.Unlock()
			} else if p.connections[i] != nil {
				if p.connections[i].Close() != nil {
					p.uncertain = true
					p.err = errCleanup
				}
			}
			if p.originalOwned[i] {
				p.originalOwned[i] = false
				var closeOriginal func() error
				if p.original[i] != nil {
					closeOriginal = p.original[i].Close
				} else {
					fd := p.originalFD[i]
					closeOriginal = func() error { return syscall.Close(fd) }
				}
				if p.originalClose[i].run(closeOriginal) != nil {
					p.uncertain = true
					p.err = errCleanup
				}
			}
		}
		if !p.uncertain {
			nativePacketRoots.Lock()
			delete(nativePacketRoots.held, p)
			nativePacketRoots.Unlock()
		} else {
			p.err = errCleanup
		}
	})
	return p.err
}
