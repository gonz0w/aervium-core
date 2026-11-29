package catalogwire

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

var (
	ErrTransport = errors.New("protected-role transport rejected")
	ErrCleanup   = errors.New("protected-role transport cleanup unconfirmed")
)

// Transport counts all socket I/O, including driver prefetch, before decoding.
// It owns the supplied Conn but not any driver/process/controller. Close retains
// ownership until underlying close and all admitted I/O/deadline calls return;
// a Close error is sticky. No deadline expiry or GC establishes cleanup.
type Transport struct {
	cancelStop          func() bool
	cancelDone          chan struct{}
	deadlineMu          sync.Mutex
	fullReadMu          sync.Mutex
	fullReader          *FullReader
	raw                 net.Conn
	ctx                 context.Context
	deadline            time.Time
	mu, readMu, writeMu sync.Mutex
	calls               sync.WaitGroup
	rx, tx              int
	rxLimit, txLimit    int
	failed, closing     bool
	closeDone           chan struct{}
	closeErr            error
}

// Wrap transfers ownership of nonnil raw even on error: a returned Transport must
// still be closed. Caller must pass its original, live, bounded attempt context.
// This component never renews the attempt or constructs/dials a connection.
func Wrap(ctx context.Context, raw net.Conn) (*Transport, error) { return wrap(ctx, raw, false) }
func wrap(ctx context.Context, raw net.Conn, full bool) (*Transport, error) {
	if raw == nil {
		return nil, ErrTransport
	}
	c := &Transport{raw: raw, ctx: ctx, closeDone: make(chan struct{}), cancelDone: make(chan struct{}), rxLimit: ReceiveBytes, txLimit: SendBytes}
	if full {
		c.rxLimit, c.txLimit = FullReceiveBytes, FullSendBytes
		c.fullReader = NewFullReader(fullTransportRaw{c})
	}
	if ctx == nil {
		c.failed = true
		close(c.cancelDone)
		return c, ErrTransport
	}
	d, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || !d.After(time.Now()) || time.Until(d) > 5*time.Second {
		c.failed = true
		close(c.cancelDone)
		return c, ErrTransport
	}
	c.deadline = d
	if raw.SetDeadline(d) != nil {
		c.failed = true
		close(c.cancelDone)
		return c, ErrTransport
	}
	c.cancelStop = context.AfterFunc(ctx, func() {
		defer close(c.cancelDone)
		c.fail()
		c.deadlineMu.Lock()
		defer c.deadlineMu.Unlock()
		_ = c.raw.SetDeadline(time.Now())
	})
	return c, nil
}
func (c *Transport) start() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.failed || c.ctx == nil || c.ctx.Err() != nil {
		c.failed = true
		return false
	}
	c.calls.Add(1)
	return true
}
func (c *Transport) fail() { c.mu.Lock(); c.failed = true; c.mu.Unlock() }
func (c *Transport) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return ErrTransport
	}
	return nil
}
func (c *Transport) live() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.failed || c.ctx.Err() != nil {
		c.failed = true
		return false
	}
	return true
}
func (c *Transport) readOriginal(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if !c.start() {
		return 0, ErrTransport
	}
	defer c.calls.Done()
	if len(b) == 0 {
		return 0, nil
	}
	if c.rx == c.receiveLimit() {
		c.fail()
		return 0, ErrTransport
	}
	if len(b) > c.receiveLimit()-c.rx {
		b = b[:c.receiveLimit()-c.rx]
	}
	n, err := c.raw.Read(b)
	if n < 0 || n > len(b) {
		c.fail()
		return 0, ErrTransport
	}
	c.rx += n
	if !c.live() {
		return 0, ErrTransport
	}
	if err == io.EOF {
		return n, io.EOF
	}
	if err != nil || n == 0 {
		c.fail()
		return n, ErrTransport
	}
	return n, nil
}
func (c *Transport) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.start() {
		return 0, ErrTransport
	}
	defer c.calls.Done()
	if len(b) > c.sendLimit()-c.tx {
		c.fail()
		return 0, ErrTransport
	}
	if len(b) == 0 {
		return 0, nil
	}
	n, err := c.raw.Write(b)
	if n < 0 || n > len(b) {
		c.fail()
		return 0, ErrTransport
	}
	c.tx += n
	if !c.live() {
		return n, ErrTransport
	}
	if err != nil || n != len(b) {
		c.fail()
		return n, ErrTransport
	}
	return n, nil
}
func (c *Transport) Close() error {
	c.mu.Lock()
	if c.closing {
		done := c.closeDone
		c.mu.Unlock()
		<-done
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		return err
	}
	c.closing = true
	c.mu.Unlock()
	err := c.raw.Close()
	if c.cancelStop != nil && c.cancelStop() {
		close(c.cancelDone)
	}
	<-c.cancelDone
	c.calls.Wait()
	c.mu.Lock()
	if err != nil {
		c.closeErr = ErrCleanup
		c.failed = true
	}
	close(c.closeDone)
	result := c.closeErr
	c.mu.Unlock()
	return result
}
func (c *Transport) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *Transport) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }
func (c *Transport) set(t time.Time, fn func(time.Time) error) error {
	if !c.start() {
		return ErrTransport
	}
	defer c.calls.Done()
	if t.IsZero() || t.After(c.deadline) {
		t = c.deadline
	}
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.ctx.Err() != nil {
		c.fail()
		return ErrTransport
	}
	if fn(t) != nil {
		c.fail()
		return ErrTransport
	}
	return nil
}
func (c *Transport) SetDeadline(t time.Time) error      { return c.set(t, c.raw.SetDeadline) }
func (c *Transport) SetReadDeadline(t time.Time) error  { return c.set(t, c.raw.SetReadDeadline) }
func (c *Transport) SetWriteDeadline(t time.Time) error { return c.set(t, c.raw.SetWriteDeadline) }

var _ net.Conn = (*Transport)(nil)
