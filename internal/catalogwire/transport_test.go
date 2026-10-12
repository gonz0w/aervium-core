package catalogwire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type fakeConn struct {
	mu                                         sync.Mutex
	input                                      *bytes.Reader
	readCalls, writeCalls, closeCalls, written int
	deadline                                   time.Time
	closeError, deadlineError                  error
	shortWrite, zeroRead                       bool
	entered, release                           chan struct{}
}

func (f *fakeConn) Read(b []byte) (int, error) {
	f.mu.Lock()
	f.readCalls++
	f.mu.Unlock()
	if f.entered != nil {
		close(f.entered)
		<-f.release
	}
	if f.zeroRead {
		return 0, nil
	}
	return f.input.Read(b)
}
func (f *fakeConn) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeCalls++
	n := len(b)
	if f.shortWrite {
		n--
	}
	f.written += n
	return n, nil
}
func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closeCalls++
	return f.closeError
}
func (f *fakeConn) LocalAddr() net.Addr  { return &net.UnixAddr{Name: "synthetic", Net: "unix"} }
func (f *fakeConn) RemoteAddr() net.Addr { return f.LocalAddr() }
func (f *fakeConn) SetDeadline(d time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadline = d
	return f.deadlineError
}
func (f *fakeConn) SetReadDeadline(d time.Time) error  { return f.SetDeadline(d) }
func (f *fakeConn) SetWriteDeadline(d time.Time) error { return f.SetDeadline(d) }
func attempt(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	return ctx
}
func wrapped(t *testing.T, f *fakeConn) *Transport {
	t.Helper()
	c, e := Wrap(attempt(t), f)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if c.Close() != nil && f.closeError == nil {
			t.Error("cleanup")
		}
	})
	return c
}
func TestTransportInclusiveBudgets(t *testing.T) {
	f := &fakeConn{input: bytes.NewReader(bytes.Repeat([]byte{'x'}, ReceiveBytes+1))}
	c := wrapped(t, f)
	b := make([]byte, ReceiveBytes+1)
	n, e := c.Read(b)
	if e != nil || n != ReceiveBytes {
		t.Fatal("receive cap", n, e)
	}
	if n, e = c.Read(b); n != 0 || e != ErrTransport {
		t.Fatal("receive overflow")
	}
	if f.readCalls != 1 {
		t.Fatal("overflow performed extra read")
	}
	f = &fakeConn{input: bytes.NewReader(nil)}
	c = wrapped(t, f)
	if n, e = c.Write(make([]byte, SendBytes)); n != SendBytes || e != nil {
		t.Fatal("send cap")
	}
	if n, e = c.Write([]byte{1}); n != 0 || e != ErrTransport || f.writeCalls != 1 {
		t.Fatal("send overflow escaped")
	}
	f = &fakeConn{input: bytes.NewReader(nil)}
	c = wrapped(t, f)
	if n, e = c.Write(make([]byte, SendBytes+1)); n != 0 || e != ErrTransport || f.writeCalls != 0 {
		t.Fatal("oversized write truncated")
	}
}
func TestTransportDeadlineAndCancellation(t *testing.T) {
	f := &fakeConn{input: bytes.NewReader(nil)}
	ctx := attempt(t)
	c, e := Wrap(ctx, f)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	expected, _ := ctx.Deadline()
	for _, set := range []func(time.Time) error{c.SetDeadline, c.SetReadDeadline, c.SetWriteDeadline} {
		for _, d := range []time.Time{{}, expected.Add(time.Hour)} {
			if set(d) != nil || !f.deadline.Equal(expected) {
				t.Fatal("original deadline extended")
			}
		}
	}
	// Real local pipe proves cancellation interrupts an already blocking read.
	left, right := net.Pipe()
	defer right.Close()
	ctx2, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	actual, e := Wrap(ctx2, left)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, err := actual.Read(make([]byte, 1)); done <- err }()
	cancel()
	select {
	case e := <-done:
		if e != ErrTransport {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt read")
	}
	if actual.Close() != nil || actual.Err() != ErrTransport {
		t.Fatal("cancel cleanup")
	}
}
func TestTransportPartialAcquisitionAndStickyFaults(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	long, longCancel := context.WithTimeout(context.Background(), time.Hour)
	defer longCancel()
	for _, ctx := range []context.Context{nil, context.Background(), cancelled, long} {
		f := &fakeConn{input: bytes.NewReader(nil)}
		c, e := Wrap(ctx, f)
		if c == nil || e != ErrTransport || c.Close() != nil || f.closeCalls != 1 {
			t.Fatal("partial connection lost")
		}
	}
	if c, e := Wrap(attempt(t), nil); c != nil || e != ErrTransport {
		t.Fatal("nil raw")
	}
	private := errors.New("PRIVATE_DRIVER_ERROR_CANARY")
	f := &fakeConn{input: bytes.NewReader(nil), deadlineError: private}
	c, e := Wrap(attempt(t), f)
	if c == nil || e != ErrTransport || c.Close() != nil {
		t.Fatal("deadline failure ownership")
	}
	for _, fault := range []string{"zero-read", "short-write", "close", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			f := &fakeConn{input: bytes.NewReader([]byte{1})}
			c := wrapped(t, f)
			switch fault {
			case "zero-read":
				f.zeroRead = true
				if _, e := c.Read(make([]byte, 1)); e != ErrTransport {
					t.Fatal(e)
				}
			case "short-write":
				f.shortWrite = true
				if _, e := c.Write([]byte{1, 2}); e != ErrTransport {
					t.Fatal(e)
				}
			case "deadline":
				f.deadlineError = private
				if c.SetDeadline(time.Now()) != ErrTransport {
					t.Fatal("deadline error")
				}
			case "close":
				f.closeError = private
				if c.Close() != ErrCleanup {
					t.Fatal("close error")
				}
				f.closeError = nil
				if c.Close() != ErrCleanup || f.closeCalls != 1 {
					t.Fatal("close error erased/retried")
				}
				f.closeError = private
			}
			if c.Err() != ErrTransport {
				t.Fatal("fault not sticky")
			}
			if _, e := c.Write([]byte{1}); e != ErrTransport {
				t.Fatal("failed transport reused")
			}
		})
	}
	// A clean EOF is not itself a transport error; early EOF is rejected by Reader.
	f = &fakeConn{input: bytes.NewReader(nil)}
	c = wrapped(t, f)
	if n, e := c.Read(make([]byte, 1)); n != 0 || e != io.EOF || c.Err() != nil {
		t.Fatal("clean EOF")
	}
}
func TestTransportCloseHoldsInFlightOwnership(t *testing.T) {
	f := &fakeConn{input: bytes.NewReader([]byte{1}), entered: make(chan struct{}), release: make(chan struct{})}
	c := wrapped(t, f)
	readDone := make(chan struct{})
	go func() { _, _ = c.Read(make([]byte, 1)); close(readDone) }()
	<-f.entered
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	// Wait until the actual close operation began, then prove it cannot return
	// while the admitted Read remains alive, even if raw.Close returned nil.
	for {
		f.mu.Lock()
		n := f.closeCalls
		f.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-closed:
		t.Fatal("released live Read")
	default:
	}
	close(f.release)
	<-readDone
	if e := <-closed; e != nil {
		t.Fatal(e)
	}
	if _, e := c.Read(make([]byte, 1)); e != ErrTransport {
		t.Fatal("closed reuse")
	}
}
func TestIndependentConcurrentTransports(t *testing.T) {
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() {
			f := &fakeConn{input: bytes.NewReader(bytes.Repeat([]byte{'a'}, ReceiveBytes))}
			c, e := Wrap(attempt(t), f)
			if e != nil {
				t.Error(e)
				return
			}
			// Concurrent Close callers share exactly one underlying close and result.
			var closes sync.WaitGroup
			for range 4 {
				closes.Go(func() {
					if c.Close() != nil {
						t.Error("close")
					}
				})
			}
			closes.Wait()
			f.mu.Lock()
			n := f.closeCalls
			f.mu.Unlock()
			if n != 1 {
				t.Error("duplicate close")
			}
		})
	}
	workers.Wait()
}

type deadlineGate struct {
	*fakeConn
	gateMu           sync.Mutex
	calls            int
	entered, release chan struct{}
}

func (g *deadlineGate) SetDeadline(d time.Time) error {
	g.gateMu.Lock()
	g.calls++
	n := g.calls
	g.gateMu.Unlock()
	if n > 1 {
		close(g.entered)
		<-g.release
	}
	return g.fakeConn.SetDeadline(d)
}
func TestCloseJoinsCancellationHandler(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw := &deadlineGate{fakeConn: &fakeConn{input: bytes.NewReader(nil)}, entered: make(chan struct{}), release: make(chan struct{})}
	c, e := Wrap(ctx, raw)
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	<-raw.entered
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	for {
		raw.mu.Lock()
		n := raw.closeCalls
		raw.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("released cancellation worker")
	default:
	}
	close(raw.release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if c.Err() != ErrTransport {
		t.Fatal("cancel failure erased")
	}
}
