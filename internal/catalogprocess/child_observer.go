// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

// Explicit private scheduling seams. The isolated module binds its real driver;
// supplied dial/guard metadata does not establish native socket/SQL/OS authority.
// There is no installed/native constructor or executable caller here.
type childObserverOps struct {
	dial   func(context.Context) (net.Conn, error)
	driver func(context.Context, int64, net.Conn, io.Writer) error
	guard  func(context.Context, string) error
	close  func() error
}
type childObserverResult struct{ bytes []byte }

func (childObserverResult) String() string     { return "[child observer result redacted]" }
func (p childObserverResult) GoString() string { return p.String() }

type childObserver struct {
	mu, writeMu                         sync.Mutex
	child                               *childCustody
	ctx, parent                         context.Context
	cancel                              context.CancelFunc
	deadline                            time.Time
	stop                                func() bool
	done                                chan struct{}
	bound                               packetBoundWatch
	ops                                 childObserverOps
	conn                                *childObserverConn
	failed, writerClosed, ran, complete bool
	arrival                             observerArrival
	data                                [1536]byte
	used                                int
}

var childObserverRoots = struct {
	sync.Mutex
	held map[*childObserver]struct{}
}{held: make(map[*childObserver]struct{})}

func (*childObserver) String() string     { return "[child observer custody redacted]" }
func (p *childObserver) GoString() string { return p.String() }

// Wrapper Close records the actual underlying return once. Driver Close is an
// independent obligation; owner cleanup cannot turn its omission into success.
type childObserverConn struct {
	net.Conn
	mu       sync.Mutex
	once     sync.Once
	returned bool
	err      error
}

func (*childObserverConn) String() string     { return "[child observer connection redacted]" }
func (p *childObserverConn) GoString() string { return p.String() }
func (c *childObserverConn) Close() error {
	c.once.Do(func() { e := c.Conn.Close(); c.mu.Lock(); c.returned = true; c.err = e; c.mu.Unlock() })
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}
func (c *childObserverConn) joined() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.returned && c.err == nil
}
func newChildObserver(p *childCustody, ops childObserverOps) (*childObserver, error) {
	if p == nil || p.state == nil || p.state.kind != "observer" || !p.state.live() || ops.dial == nil || ops.driver == nil {
		return nil, errClient
	}
	d, _ := p.state.ctx.Deadline()
	// Final child close cancels its own context even on success. Retain this
	// outer wall from the original parent, never from that cleanup cancellation.
	ctx, cancel := context.WithDeadline(p.state.parent, d)
	s := &childObserver{child: p, ctx: ctx, parent: p.state.parent, cancel: cancel, deadline: d, ops: ops, done: make(chan struct{})}
	childObserverRoots.Lock()
	if len(childObserverRoots.held) != 0 {
		childObserverRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	childObserverRoots.held[s] = struct{}{}
	childObserverRoots.Unlock()
	s.stop = context.AfterFunc(ctx, func() { defer close(s.done); s.fail() })
	return s, nil
}
func (s *childObserver) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && liveContext(s.ctx) && time.Now().Before(s.deadline)
}
func (s *childObserver) fail() {
	s.mu.Lock()
	if s.failed {
		s.mu.Unlock()
		return
	}
	s.failed = true
	c := s.conn
	s.mu.Unlock()
	s.cancel()
	if c != nil {
		_ = c.SetDeadline(time.Now())
	} // actual callback return is joined below
}
func (s *childObserver) guard(ctx context.Context, stage string) bool {
	if !s.live() || !liveContext(ctx) || s.child.state.guard(ctx, stage) != nil || s.ops.guard != nil && s.ops.guard(ctx, stage) != nil || !s.live() || !liveContext(ctx) {
		s.fail()
		return false
	}
	return true
}
func (s *childObserver) Write(b []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	closed := s.writerClosed
	s.mu.Unlock()
	if closed || !s.guard(s.ctx, "before-observer-output") {
		s.fail()
		return 0, errClient
	}
	accepted, e := s.arrival.Observe(b)
	if e != nil || len(b) == 0 || len(b) > len(s.data)-s.used || len(accepted) != len(b) {
		s.fail()
		return 0, errClient
	}
	copy(s.data[s.used:], accepted)
	s.used += len(accepted)
	if !s.guard(s.ctx, "after-observer-output") {
		return 0, errClient
	}
	return len(b), nil
}
func (s *childObserver) endOutput() bool {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	closed := s.writerClosed
	s.writerClosed = true
	s.mu.Unlock()
	if closed {
		return s.arrival.Complete()
	}
	// Logical producer completion only. Actual installed stdout EOF/Wait is a
	// separate future process boundary, never inferred from this local buffer.
	return s.arrival.EOF() == nil && s.arrival.Complete()
}
func (s *childObserver) run(ctx context.Context, pid int64) (err error) {
	s.mu.Lock()
	ran := s.ran
	s.ran = true
	s.mu.Unlock()
	if ran || pid < 1 || pid > 2147483647 || !s.guard(ctx, "before-observer-dial") {
		s.fail()
		return errClient
	}
	d, _ := ctx.Deadline()
	s.mu.Lock()
	if d.Before(s.deadline) {
		s.deadline = d
	}
	d = s.deadline
	s.mu.Unlock()
	retained, cancel := context.WithDeadline(s.ctx, d)
	done := make(chan struct{})
	stop := context.AfterFunc(retained, func() { defer close(done); s.fail() })
	s.bound = packetBoundWatch{stop, done, cancel}
	activeDone := make(chan struct{})
	activeStop := context.AfterFunc(ctx, func() { defer close(activeDone); s.fail() })
	defer func() {
		if activeStop() {
			close(activeDone)
		}
		<-activeDone
		if err != nil || !s.live() || !liveContext(ctx) {
			s.fail()
			err = errClient
		}
	}()
	raw, e := s.ops.dial(retained)
	s.mu.Lock()
	if raw != nil {
		s.conn = &childObserverConn{Conn: raw}
	}
	c := s.conn
	s.mu.Unlock()
	if e != nil || c == nil || !s.guard(ctx, "after-observer-dial") {
		s.fail()
		return errClient
	}
	if !s.guard(ctx, "before-observer-driver") {
		return errClient
	}
	e = s.ops.driver(retained, pid, c, s)
	outputOK := s.endOutput() // joins an actual pending output Write before final cleanup
	driverJoined := c.joined()
	if e != nil || !outputOK || !driverJoined || !s.guard(ctx, "after-observer-driver") {
		s.fail()
		return errClient
	}
	s.mu.Lock()
	s.complete = true
	s.mu.Unlock()
	return nil
}
func (s *childObserver) finish() error {
	// Driver owns Close, but every partial/failed acquisition must be attempted
	// independently even when driver was never called or omitted its cleanup.
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	s.endOutput()
	if c != nil && c.Close() != nil {
		s.fail()
	}
	if s.ops.guard != nil && s.ops.guard(s.ctx, "final-observer-transport") != nil {
		s.fail()
	}
	if s.ops.close != nil && s.ops.close() != nil {
		s.fail()
	}
	if s.stop() {
		close(s.done)
	}
	<-s.done
	if s.bound.stop != nil {
		if s.bound.stop() {
			close(s.bound.done)
		}
		<-s.bound.done
		s.bound.cancel()
	}
	s.mu.Lock()
	ok := s.complete && !s.failed && liveContext(s.parent) && time.Now().Before(s.deadline) && c != nil && c.joined()
	s.mu.Unlock()
	s.cancel()
	if !ok {
		return errCleanup
	}
	childObserverRoots.Lock()
	delete(childObserverRoots.held, s)
	childObserverRoots.Unlock()
	return nil
}
func (p *childCustody) observeDriver(ops childObserverOps) (result childObserverResult, err error) {
	s, e := newChildObserver(p, ops)
	if e != nil {
		if p != nil && p.state != nil {
			p.state.fail()
			_ = p.close()
		}
		return result, errClient
	}
	defer func() {
		if err != nil {
			s.fail()
		}
		if p.close() != nil {
			s.fail()
		}
		if s.finish() != nil {
			err = errCleanup
		}
		if err != nil {
			result = childObserverResult{}
		}
	}()
	if p.observe(s.run) != nil {
		return result, errClient
	}
	s.writeMu.Lock()
	result.bytes = slices.Clone(s.data[:s.used])
	s.writeMu.Unlock()
	return result, nil
}
