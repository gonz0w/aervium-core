// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type observerSocketSourcesTest struct {
	mu                   sync.Mutex
	fault                bool
	guards, closes       int
	guardHook, closeHook func()
	closeErr             error
}

func (s *observerSocketSourcesTest) guard() error {
	s.mu.Lock()
	s.guards++
	h := s.guardHook
	s.mu.Unlock()
	if h != nil {
		h()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fault {
		return errInstalled
	}
	return nil
}
func (s *observerSocketSourcesTest) close() error {
	s.mu.Lock()
	s.closes++
	h := s.closeHook
	s.mu.Unlock()
	if h != nil {
		h()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeErr
}
func socketOpsTest(t *testing.T) (observerSocketOps, *observerSocketSourcesTest, *childObserverConnTest, installedTarget, *atomic.Int32) {
	t.Helper()
	_, _, _, target := installedTestChain(t)
	sources := &observerSocketSourcesTest{}
	c := observerConnTest(t)
	inspects := new(atomic.Int32)
	ops := observerSocketOps{hold: func(context.Context, installedTarget) (observerSocketSources, error) { return sources, nil }, dial: func(context.Context) (net.Conn, error) { return c, nil }, inspect: func(net.Conn, installedTarget) error { inspects.Add(1); return nil }}
	return ops, sources, c, target, inspects
}
func socketKeepTest(t *testing.T, p *observerSocket) {
	t.Helper()
	if p != nil {
		t.Cleanup(func() {
			p.fail()
			_ = p.finish()
			observerSocketRoots.Lock()
			delete(observerSocketRoots.held, p.observerSocketState)
			observerSocketRoots.Unlock()
		})
	}
}
func TestObserverSocketLifecycleCopiesAndPostCloseGuard(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ops, s, c, target, inspects := socketOpsTest(t)
	p, e := newObserverSocket(ctx, target, ops)
	socketKeepTest(t, p)
	if e != nil || p.guard(ctx) != nil {
		t.Fatal("acquire", e)
	}
	copyP := *p
	if copyP.Close() != nil || p.Close() != nil || c.closes.Load() != 1 {
		t.Fatal("stream close duplicated")
	}
	before := inspects.Load()
	if p.guard(ctx) != nil || inspects.Load() != before {
		t.Fatal("closed fd inspected/reopened")
	}
	s.mu.Lock()
	closed := s.closes
	s.mu.Unlock()
	if closed != 0 {
		t.Fatal("namespace closed with stream")
	}
	if copyP.finish() != nil || p.finish() != nil {
		t.Fatal("final join")
	}
	s.mu.Lock()
	closed = s.closes
	s.mu.Unlock()
	if closed != 1 {
		t.Fatal("namespace close duplicated")
	}
	observerSocketRoots.Lock()
	held := len(observerSocketRoots.held)
	observerSocketRoots.Unlock()
	if held != 0 {
		t.Fatal("successful socket retained")
	}
	if fmt.Sprintf("%v %#v", p, p) != "[observer socket custody redacted] [observer socket custody redacted]" {
		t.Fatal("metadata escaped")
	}
}
func TestObserverSocketFaultsCannotRetryOrRevive(t *testing.T) {
	for _, fault := range []string{"hold-nil", "hold-partial", "source", "dial-nil", "dial-partial", "inspect", "stream-close", "source-close", "post-close-source"} {
		t.Run(fault, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			ops, s, c, target, _ := socketOpsTest(t)
			var dials atomic.Int32
			dial := ops.dial
			ops.dial = func(ctx context.Context) (net.Conn, error) {
				dials.Add(1)
				if fault == "dial-nil" {
					return nil, errClient
				}
				raw, e := dial(ctx)
				if fault == "dial-partial" {
					e = errClient
				}
				return raw, e
			}
			if fault == "hold-nil" {
				ops.hold = func(context.Context, installedTarget) (observerSocketSources, error) { return nil, errClient }
			}
			if fault == "hold-partial" {
				ops.hold = func(context.Context, installedTarget) (observerSocketSources, error) { return s, errClient }
			}
			if fault == "source" {
				s.fault = true
			}
			if fault == "source-close" {
				s.closeErr = errCleanup
			}
			if fault == "stream-close" {
				c.closeErr = errCleanup
			}
			if fault == "inspect" {
				ops.inspect = func(net.Conn, installedTarget) error { return errInstalled }
			}
			p, e := newObserverSocket(ctx, target, ops)
			socketKeepTest(t, p)
			if p == nil {
				t.Fatal("partial custody lost")
			}
			if e == nil {
				if fault == "post-close-source" {
					_ = p.Close()
					s.mu.Lock()
					s.fault = true
					s.mu.Unlock()
					if p.guard(ctx) == nil {
						t.Fatal("namespace substituted after stream close")
					}
				}
				if p.finish() == nil {
					t.Fatal("failed final join succeeded")
				}
			}
			if p.finish() == nil {
				t.Fatal("late nil revived")
			}
			if dials.Load() > 1 {
				t.Fatal("dial retried")
			}
			second, e := newObserverSocket(ctx, target, ops)
			if e == nil || second != nil {
				t.Fatal("failed attempt replaced")
			}
			if fault != "hold-nil" {
				s.mu.Lock()
				n := s.closes
				s.mu.Unlock()
				if n != 1 {
					t.Fatal("partial source not joined once", n)
				}
			}
			if fault == "dial-partial" || fault == "inspect" || fault == "stream-close" || fault == "source-close" || fault == "post-close-source" {
				if c.closes.Load() != 1 {
					t.Fatal("actual stream not closed once", c.closes.Load())
				}
			}
		})
	}
}
func TestObserverSocketPendingAcquisitionCancellation(t *testing.T) {
	for _, stage := range []string{"hold", "dial", "inspect"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			ops, _, _, target, _ := socketOpsTest(t)
			entered, release := make(chan struct{}), make(chan struct{})
			hold, dial, inspect := ops.hold, ops.dial, ops.inspect
			block := func() { close(entered); <-release }
			if stage == "hold" {
				ops.hold = func(ctx context.Context, v installedTarget) (observerSocketSources, error) {
					block()
					return hold(ctx, v)
				}
			}
			if stage == "dial" {
				ops.dial = func(ctx context.Context) (net.Conn, error) { block(); return dial(ctx) }
			}
			if stage == "inspect" {
				ops.inspect = func(c net.Conn, v installedTarget) error { block(); return inspect(c, v) }
			}
			type answer struct {
				p *observerSocket
				e error
			}
			done := make(chan answer, 1)
			go func() { p, e := newObserverSocket(ctx, target, ops); done <- answer{p, e} }()
			<-entered
			cancel()
			runtime.GC()
			observerSocketRoots.Lock()
			n := len(observerSocketRoots.held)
			observerSocketRoots.Unlock()
			if n != 1 {
				t.Fatal("unregistered acquisition")
			}
			select {
			case <-done:
				t.Fatal("pending provider fabricated")
			default:
			}
			close(release)
			v := <-done
			socketKeepTest(t, v.p)
			if v.e == nil || v.p == nil || v.p.finish() == nil {
				t.Fatal("late provider nil revived")
			}
		})
	}
}
func TestObserverSocketPendingFinalJoinsAndShorterIOWall(t *testing.T) {
	for _, stage := range []string{"stream", "namespace", "earlier-deadline"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			ops, s, c, target, _ := socketOpsTest(t)
			p, e := newObserverSocket(ctx, target, ops)
			socketKeepTest(t, p)
			if e != nil {
				t.Fatal(e)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			block := func() { close(entered); <-release }
			if stage == "stream" {
				c.closeHook = block
			} else {
				s.mu.Lock()
				s.closeHook = block
				s.mu.Unlock()
			}
			if stage == "earlier-deadline" {
				if p.SetDeadline(time.Now().Add(100*time.Millisecond)) != nil || p.SetDeadline(time.Time{}) != nil {
					t.Fatal("deadline")
				}
			}
			done := make(chan error, 1)
			go func() { done <- p.finish() }()
			<-entered
			if stage == "earlier-deadline" {
				p.mu.Lock()
				d := p.deadline
				p.mu.Unlock()
				timer := time.NewTimer(time.Until(d))
				<-timer.C
				if !liveContext(ctx) {
					t.Fatal("outer bound expired")
				}
			} else {
				cancel()
			}
			runtime.GC()
			select {
			case <-done:
				t.Fatal("pending cleanup fabricated")
			default:
			}
			close(release)
			if <-done == nil || p.finish() == nil {
				t.Fatal("late cleanup revived")
			}
		})
	}
}
func TestObserverSocketPartialConnectionMethodsRefuse(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ops, _, _, target, _ := socketOpsTest(t)
	ops.dial = func(context.Context) (net.Conn, error) { return nil, errClient }
	p, e := newObserverSocket(ctx, target, ops)
	socketKeepTest(t, p)
	if e == nil || p == nil {
		t.Fatal("partial")
	}
	if p.SetDeadline(time.Now()) == nil || p.SetReadDeadline(time.Now()) == nil || p.SetWriteDeadline(time.Now()) == nil || p.LocalAddr() != nil || p.RemoteAddr() != nil {
		t.Fatal("partial methods admitted")
	}
}
func TestObserverSocketPeerIndependentXUCredVectors(t *testing.T) {
	// Independently encoded ABI offsets, not production field serializers.
	w := installedServer{pid: 1234, uid: 103, gid: 203, groups: [3]int64{203, 302, 0}, count: 2}
	b := make([]byte, 88)
	binary.LittleEndian.PutUint32(b[4:8], 103)
	binary.LittleEndian.PutUint16(b[8:10], 3)
	binary.LittleEndian.PutUint32(b[12:16], 203)
	binary.LittleEndian.PutUint32(b[16:20], 203)
	binary.LittleEndian.PutUint32(b[20:24], 302)
	binary.LittleEndian.PutUint32(b[80:84], 1234)
	if !observerSocketPeer(b, w) {
		t.Fatal("cached listen credentials refused")
	}
	for _, offset := range []int{0, 4, 8, 10, 11, 12, 16, 20, 24, 75, 76, 79, 80, 84, 87} {
		bad := append([]byte(nil), b...)
		bad[offset] ^= 1
		if observerSocketPeer(bad, w) {
			t.Fatal("hostile credential accepted", offset)
		}
	}
	if observerSocketPeer(b[:87], w) || observerSocketPeer(append(b, 0), w) {
		t.Fatal("ABI length accepted")
	}
	for _, count := range []uint16{0, 1, 2, 4, 15, 16, 17, 65535} {
		bad := append([]byte(nil), b...)
		binary.LittleEndian.PutUint16(bad[8:10], count)
		if observerSocketPeer(bad, w) {
			t.Fatal("truncated/extra groups accepted", count)
		}
	}
	w.pid = 4321
	if observerSocketPeer(b, w) {
		t.Fatal("backend PID replaced cached listener PID")
	}
}
func TestObserverSocketChildDriverCompositionAndFinalNamespaceGate(t *testing.T) {
	for _, fault := range []string{"normal", "post-close-source", "namespace-close", "pending-final"} {
		t.Run(fault, func(t *testing.T) {
			p, root, ctx, cancel, _, binding := observerChildTest(t, "runtime")
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("admit")
			}
			ops, s, _, _, _ := socketOpsTest(t)
			target := p.state.sources.state.target
			var transport *observerSocket
			var entered, release chan struct{}
			if fault == "namespace-close" {
				s.closeErr = errCleanup
			}
			if fault == "pending-final" {
				entered, release = make(chan struct{}), make(chan struct{})
				s.closeHook = func() { close(entered); <-release }
			}
			childOps := childObserverOps{dial: func(work context.Context) (net.Conn, error) {
				var e error
				transport, e = newObserverSocket(work, target, ops)
				socketKeepTest(t, transport)
				if transport == nil {
					return nil, e
				}
				return transport, e
			}, driver: func(work context.Context, pid int64, c net.Conn, out io.Writer) error {
				e := observerDriverTest(work, pid, c, out)
				if fault == "post-close-source" {
					s.mu.Lock()
					s.fault = true
					s.mu.Unlock()
				}
				return e
			}, guard: func(work context.Context, stage string) error {
				if transport == nil {
					if stage == "before-observer-dial" {
						return nil
					}
					return errInstalled
				}
				return transport.guard(work)
			}, close: func() error {
				if transport == nil {
					return nil
				}
				return transport.finish()
			}}
			type answer struct {
				r childObserverResult
				e error
			}
			done := make(chan answer, 1)
			go func() { r, e := p.observeDriver(childOps); done <- answer{r, e} }()
			if fault == "pending-final" {
				<-entered
				cancel()
				runtime.GC()
				select {
				case <-done:
					t.Fatal("namespace close fabricated")
				default:
				}
				close(release)
			}
			v := <-done
			if fault == "normal" {
				if v.e != nil || string(v.r.bytes) != childObserverFramesTest {
					t.Fatal("normal composed observer", v.e)
				}
			} else if v.e == nil || len(v.r.bytes) != 0 {
				t.Fatal("namespace fault published", fault, v.e)
			}
		})
	}
}
func TestObserverSocketTargetRejectsUnboundAndForeign(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ops, _, _, target, _ := socketOpsTest(t)
	for _, fault := range []string{"digest", "path", "inode", "uid", "gid", "groups", "pid"} {
		v := target
		switch fault {
		case "digest":
			v.digest = ""
		case "path":
			v.socket.path = "/tmp/alternate"
		case "inode":
			v.socket.inode = 0
		case "uid":
			v.socket.uid = 0
		case "gid":
			v.socket.gid = v.server.gid
		case "groups":
			v.server.groups = [3]int64{203, 999, 0}
		case "pid":
			v.server.pid = 2147483648
		}
		if p, e := newObserverSocket(ctx, v, ops); p != nil || e == nil {
			t.Fatal("invalid target allocated", fault)
		}
	}
	if !strings.Contains(fmt.Sprint(target), "redacted") {
		t.Fatal("target disclosure")
	}
}

func TestObserverSocketPendingGuardAndCopiedFinishJoin(t *testing.T) {
	for _, stage := range []string{"namespace", "peer"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			ops, s, _, target, _ := socketOpsTest(t)
			p, e := newObserverSocket(ctx, target, ops)
			socketKeepTest(t, p)
			if e != nil {
				t.Fatal(e)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			block := func() { once.Do(func() { close(entered); <-release }) }
			if stage == "namespace" {
				s.mu.Lock()
				s.guardHook = block
				s.mu.Unlock()
			} else {
				p.ops.inspect = func(net.Conn, installedTarget) error { block(); return nil }
			}
			guardDone := make(chan error, 1)
			go func() { guardDone <- p.guard(ctx) }()
			<-entered
			copied := *p
			finishDone := make(chan error, 1)
			go func() { finishDone <- copied.finish() }()
			cancel()
			runtime.GC()
			select {
			case <-guardDone:
				t.Fatal("guard fabricated")
			default:
			}
			select {
			case <-finishDone:
				t.Fatal("copied final join skipped guard")
			default:
			}
			close(release)
			if <-guardDone == nil || <-finishDone == nil {
				t.Fatal("late guard restored success")
			}
		})
	}
}
