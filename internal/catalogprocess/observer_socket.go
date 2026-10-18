// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

type observerSocketSources interface {
	guard() error
	close() error
}
type observerSocketOps struct {
	hold    func(context.Context, installedTarget) (observerSocketSources, error)
	dial    func(context.Context) (net.Conn, error)
	inspect func(net.Conn, installedTarget) error
}
type observerSocket struct{ *observerSocketState }

type observerSocketState struct {
	mu, guardMu               sync.Mutex
	ctx, parent               context.Context
	cancel                    context.CancelFunc
	deadline                  time.Time
	stop                      func() bool
	done                      chan struct{}
	ops                       observerSocketOps
	target                    installedTarget
	sources                   observerSocketSources
	conn                      net.Conn
	complete, failed, closing bool
	streamOnce, finishOnce    sync.Once
	streamReturned            bool
	streamErr, finishErr      error
}

var observerSocketRoots = struct {
	sync.Mutex
	held map[*observerSocketState]struct{}
}{held: make(map[*observerSocketState]struct{})}

func (*observerSocket) String() string     { return "[observer socket custody redacted]" }
func (p *observerSocket) GoString() string { return p.String() }
func observerSocketTarget(v installedTarget) bool {
	if v.server.count != 2 || v.server.groups[0] <= 0 || v.server.groups[1] <= v.server.groups[0] || v.server.groups[1] > 2147483647 || v.server.groups[2] != 0 || v.server.gid == v.socket.gid || !((v.server.groups[0] == v.server.gid && v.server.groups[1] == v.socket.gid) || (v.server.groups[1] == v.server.gid && v.server.groups[0] == v.socket.gid)) {
		return false
	}
	return fixedHex(v.digest, 64) && fixedHex(v.fixture, 32) && v.socket.path == installedSocket && v.socket.device >= 0 && v.socket.inode > 0 && v.socket.uid == v.server.uid && v.socket.gid > 0 && v.socket.gid <= 2147483647 && v.socket.mode == 0770 && v.server.pid > 0 && v.server.pid <= 2147483647 && v.server.uid > 0 && v.server.uid <= 2147483647 && v.server.gid > 0 && v.server.gid <= 2147483647
}
func newObserverSocket(ctx context.Context, target installedTarget, ops observerSocketOps) (*observerSocket, error) {
	if !inheritedPacketContext(ctx) || !observerSocketTarget(target) || ops.hold == nil || ops.dial == nil || ops.inspect == nil {
		return nil, errInstalled
	}
	d, _ := ctx.Deadline()
	work, cancel := context.WithCancel(ctx)
	p := &observerSocket{&observerSocketState{ctx: work, parent: ctx, cancel: cancel, deadline: d, ops: ops, target: target, done: make(chan struct{})}}
	observerSocketRoots.Lock()
	if len(observerSocketRoots.held) != 0 {
		observerSocketRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	observerSocketRoots.held[p.observerSocketState] = struct{}{}
	observerSocketRoots.Unlock()
	p.stop = context.AfterFunc(work, func() { defer close(p.done); p.fail() })
	h, e := ops.hold(work, target)
	p.sources = h
	if e == nil && h != nil && p.live() && h.guard() == nil {
		c, de := ops.dial(work)
		p.mu.Lock()
		p.conn = c
		p.mu.Unlock()
		if de == nil && c != nil && p.live() && h.guard() == nil && ops.inspect(c, target) == nil && c.SetDeadline(d) == nil && p.live() {
			p.mu.Lock()
			p.complete = true
			p.mu.Unlock()
			return p, nil
		}
	}
	p.fail()
	_ = p.finish()
	return p, errInstalled
}
func (p *observerSocket) live() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.failed && !p.closing && liveContext(p.ctx) && time.Now().Before(p.deadline)
}
func (p *observerSocket) fail() {
	p.mu.Lock()
	first := !p.failed
	p.failed = true
	c := p.conn
	p.mu.Unlock()
	p.cancel()
	if first && c != nil {
		_ = c.SetDeadline(time.Now())
	}
}
func (p *observerSocket) guard(ctx context.Context) error {
	p.guardMu.Lock()
	defer p.guardMu.Unlock()
	p.mu.Lock()
	ok := p.complete && !p.failed && !p.closing && liveContext(p.ctx) && time.Now().Before(p.deadline)
	closed, ce := p.streamReturned, p.streamErr
	p.mu.Unlock()
	if !ok || !liveContext(ctx) || p.sources.guard() != nil || closed && ce != nil || !closed && p.ops.inspect(p.conn, p.target) != nil || !p.live() {
		p.fail()
		return errInstalled
	}
	return nil
}
func (p *observerSocket) Read(b []byte) (int, error) {
	if !p.live() {
		return 0, errClient
	}
	return p.conn.Read(b)
}
func (p *observerSocket) Write(b []byte) (int, error) {
	if !p.live() {
		return 0, errClient
	}
	return p.conn.Write(b)
}
func (p *observerSocket) LocalAddr() net.Addr {
	if p.conn == nil {
		return nil
	}
	return p.conn.LocalAddr()
}
func (p *observerSocket) RemoteAddr() net.Addr {
	if p.conn == nil {
		return nil
	}
	return p.conn.RemoteAddr()
}
func (p *observerSocket) bound(d time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed {
		now := time.Now()
		if now.Before(p.deadline) {
			p.deadline = now
		}
	}
	if !d.IsZero() && d.Before(p.deadline) {
		p.deadline = d
	}
	return p.deadline
}
func (p *observerSocket) SetDeadline(d time.Time) error {
	if p.conn == nil {
		return errClient
	}
	return p.conn.SetDeadline(p.bound(d))
}
func (p *observerSocket) SetReadDeadline(d time.Time) error {
	if p.conn == nil {
		return errClient
	}
	return p.conn.SetReadDeadline(p.bound(d))
}
func (p *observerSocket) SetWriteDeadline(d time.Time) error {
	if p.conn == nil {
		return errClient
	}
	return p.conn.SetWriteDeadline(p.bound(d))
}

// Driver Close joins only the actual stream, retaining metadata/ancestor custody
// for the closed frame, child source cleanup and final transport join.
func (p *observerSocket) Close() error {
	p.streamOnce.Do(func() {
		p.guardMu.Lock()
		defer p.guardMu.Unlock()
		ok := p.conn != nil
		if p.conn != nil && p.conn.Close() != nil {
			ok = false
		}
		if p.sources == nil || p.sources.guard() != nil {
			ok = false
		}
		p.mu.Lock()
		p.streamReturned = true
		if !ok {
			p.streamErr = errCleanup
		}
		p.mu.Unlock()
		if !ok {
			p.fail()
		}
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.streamErr
}
func (p *observerSocket) finish() error {
	if p == nil {
		return errCleanup
	}
	p.finishOnce.Do(func() {
		p.mu.Lock()
		p.closing = true
		p.mu.Unlock()
		if p.Close() != nil {
			p.fail()
		}
		p.guardMu.Lock()
		if p.sources == nil || p.sources.guard() != nil {
			p.fail()
		}
		if p.sources != nil && p.sources.close() != nil {
			p.fail()
		}
		p.guardMu.Unlock()
		if p.stop() {
			close(p.done)
		}
		<-p.done
		p.mu.Lock()
		ok := p.complete && !p.failed && p.streamReturned && p.streamErr == nil && liveContext(p.parent) && time.Now().Before(p.deadline)
		p.mu.Unlock()
		p.cancel()
		if !ok {
			p.finishErr = errCleanup
			return
		}
		observerSocketRoots.Lock()
		delete(observerSocketRoots.held, p.observerSocketState)
		observerSocketRoots.Unlock()
	})
	return p.finishErr
}

// FreeBSD/amd64 xucred v0, 88-byte kernel copy. cr_groups[0] is the
// effective GID; cru2x appends the COMPLETE supplementary getgroups set,
// including a duplicate of the primary GID when it occurs in that set.
// cr_pid is cached at listen, not a current backend or liveness observation.
func observerSocketPeer(b []byte, w installedServer) bool {
	if len(b) != 88 || w.count < 1 || w.count > 3 || w.pid < 1 || w.pid > 2147483647 || w.uid < 1 || w.uid > 2147483647 || w.gid < 1 || w.gid > 2147483647 || binary.LittleEndian.Uint32(b[:4]) != 0 || binary.LittleEndian.Uint32(b[4:8]) != uint32(w.uid) || binary.LittleEndian.Uint16(b[8:10]) != uint16(w.count+1) || binary.LittleEndian.Uint32(b[12:16]) != uint32(w.gid) || binary.LittleEndian.Uint32(b[80:84]) != uint32(w.pid) {
		return false
	}
	for _, i := range []int{10, 11, 76, 77, 78, 79, 84, 85, 86, 87} {
		if b[i] != 0 {
			return false
		}
	}
	for i := 0; i < 15; i++ {
		v := binary.LittleEndian.Uint32(b[16+4*i : 20+4*i])
		if i < w.count {
			g := w.groups[i]
			if g < 1 || g > 2147483647 || i > 0 && g <= w.groups[i-1] || v != uint32(g) {
				return false
			}
		} else if v != 0 {
			return false
		}
	}
	return true
}

var _ net.Conn = (*observerSocket)(nil)
var _ io.Closer = (*observerSocket)(nil)
