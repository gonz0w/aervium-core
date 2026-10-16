// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type inheritedHandleTest struct {
	closed           <-chan struct{}
	raw              packetIO
	mu               sync.Mutex
	events           []string
	bad              string
	entered, release chan struct{}
}

func (h *inheritedHandleTest) event(stage string) error {
	h.mu.Lock()
	h.events = append(h.events, stage)
	h.mu.Unlock()
	if h.entered != nil && stage == h.bad {
		close(h.entered)
		<-h.release
		return nil
	}
	if stage == h.bad {
		return errClient
	}
	return nil
}
func (h *inheritedHandleTest) mark() error { return h.event("mark") }
func (h *inheritedHandleTest) inspect() error {
	if e := h.event("inspect"); e != nil {
		return e
	}
	if h.closed != nil {
		select {
		case <-h.closed:
			return errClient
		default:
		}
	}
	return nil
}
func (h *inheritedHandleTest) wrap() (packetIO, error) { e := h.event("wrap"); return h.raw, e }
func (h *inheritedHandleTest) close() error            { return h.event("close") }
func inheritedTest(t *testing.T, ctx context.Context, h *inheritedHandleTest, adoptErr error) (*inheritedPacket, error) {
	t.Helper()
	p, e := newInheritedPacket(ctx, inheritedPacketOps{adopt: func() (inheritedPacketHandle, error) { _ = h.event("adopt"); return h, adoptErr }, mark: func(int) error { return nil }, closeFD: func(int) error { return nil }})
	if p != nil {
		t.Cleanup(func() {
			_ = p.close()
			inheritedPacketRoots.Lock()
			delete(inheritedPacketRoots.held, p.state)
			inheritedPacketRoots.Unlock()
			if ep := p.state.endpoint; ep != nil {
				packetRoots.Lock()
				delete(packetRoots.held, ep)
				packetRoots.Unlock()
			}
		})
	}
	return p, e
}
func TestInheritedPacketOriginalAndDuplicate(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{closed: make(chan struct{})}
	h := &inheritedHandleTest{raw: raw}
	p, e := inheritedTest(t, ctx, h, nil)
	if e != nil {
		t.Fatal(e)
	}
	ep, e := p.bind(identitiesTest()[0])
	if e != nil || ep == nil || p.guard("before-worker") != nil {
		t.Fatal("binding", e)
	}
	copied := *p
	if copied.close() != nil || p.close() != nil {
		t.Fatal("copy close")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	closes := 0
	for _, e := range h.events {
		if e == "close" {
			closes++
		}
	}
	if closes != 1 || h.events[0] != "adopt" || h.events[1] != "mark" || h.events[2] != "inspect" || h.events[4] != "wrap" {
		t.Fatal("original lifetime/order", h.events)
	}
	select {
	case <-raw.closed:
	default:
		t.Fatal("duplicate survived")
	}
	inheritedPacketRoots.Lock()
	_, held := inheritedPacketRoots.held[p.state]
	inheritedPacketRoots.Unlock()
	if held {
		t.Fatal("confirmed joins held")
	}
}
func TestInheritedPacketFaultCustody(t *testing.T) {
	for _, mode := range []string{"adopt", "mark", "inspect", "wrap", "close", "duplicate-close", "foreign-parent", "rebind"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			raw := &packetIOTest{closed: make(chan struct{})}
			h := &inheritedHandleTest{raw: raw, bad: mode}
			if mode == "duplicate-close" {
				raw.closeErr = errCleanup
			}
			var ae error
			if mode == "adopt" {
				ae = errClient
			}
			p, e := inheritedTest(t, ctx, h, ae)
			if p == nil {
				t.Fatal("partial lost")
			}
			if e == nil {
				parent := identitiesTest()[0]
				if mode == "foreign-parent" {
					parent = identitiesTest()[1]
				}
				_, e = p.bind(parent)
				if mode == "rebind" {
					_, e = p.bind(parent)
				}
			}
			if e == nil && mode != "duplicate-close" {
				t.Fatal("accepted fault")
			}
			if p.close() == nil {
				t.Fatal("failed custody clean")
			}
			h.mu.Lock()
			closes := 0
			for _, event := range h.events {
				if event == "close" {
					closes++
				}
			}
			h.mu.Unlock()
			if closes != 1 {
				t.Fatal("retried original close", closes)
			}
			if mode == "wrap" || mode == "close" || mode == "duplicate-close" {
				inheritedPacketRoots.Lock()
				_, held := inheritedPacketRoots.held[p.state]
				inheritedPacketRoots.Unlock()
				if !held {
					t.Fatal("uncertainty forgotten")
				}
			}
			if _, e = p.bind(identitiesTest()[0]); e == nil {
				t.Fatal("failed bind retried")
			}
		})
	}
}
func TestInheritedPacketPendingWrapCloseRetains(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	raw := &packetIOTest{closed: make(chan struct{})}
	h := &inheritedHandleTest{raw: raw, bad: "wrap", entered: make(chan struct{}), release: make(chan struct{})}
	p, e := inheritedTest(t, ctx, h, nil)
	if e != nil {
		t.Fatal(e)
	}
	bound := make(chan error, 1)
	go func() { _, e := p.bind(identitiesTest()[0]); bound <- e }()
	<-h.entered
	copyP := *p
	done := make(chan error, 1)
	cancel()
	go func() { done <- copyP.close() }()
	runtime.GC()
	inheritedPacketRoots.Lock()
	_, held := inheritedPacketRoots.held[p.state]
	inheritedPacketRoots.Unlock()
	if !held {
		t.Fatal("pending acquisition lost")
	}
	select {
	case <-done:
		t.Fatal("unreturned wrap joined")
	default:
	}
	close(h.release)
	if <-bound == nil || <-done == nil {
		t.Fatal("late duplicate revived")
	}
	select {
	case <-raw.closed:
	default:
		t.Fatal("late duplicate not closed")
	}
}
func TestInheritedPacketPendingAdoptRoot(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	h := &inheritedHandleTest{raw: &packetIOTest{closed: make(chan struct{})}}
	var held *inheritedPacketState
	done := make(chan *inheritedPacket, 1)
	go func() {
		p, _ := newInheritedPacket(ctx, inheritedPacketOps{adopt: func() (inheritedPacketHandle, error) {
			inheritedPacketRoots.Lock()
			for s := range inheritedPacketRoots.held {
				if s.handle == nil {
					held = s
				}
			}
			inheritedPacketRoots.Unlock()
			close(entered)
			<-release
			return h, nil
		}, mark: func(int) error { return nil }, closeFD: func(int) error { return nil }})
		done <- p
	}()
	<-entered
	cancel()
	runtime.GC()
	if held == nil {
		t.Fatal("not rooted before adopt")
	}
	inheritedPacketRoots.Lock()
	_, exists := inheritedPacketRoots.held[held]
	inheritedPacketRoots.Unlock()
	if !exists {
		t.Fatal("pending adopt forgotten")
	}
	close(release)
	p := <-done
	if p == nil || p.close() == nil {
		t.Fatal("late adoption revived")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.events) != 1 || h.events[0] != "close" {
		t.Fatal("used late handle", h.events)
	}
}
func TestInheritedPacketCancellationWakesRead(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	raw := &packetIOTest{closed: make(chan struct{}), entered: make(chan struct{})}
	h := &inheritedHandleTest{raw: raw}
	p, e := inheritedTest(t, ctx, h, nil)
	if e != nil {
		t.Fatal(e)
	}
	ep, e := p.bind(identitiesTest()[0])
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, e := ep.receive(ctx); done <- e }()
	<-raw.entered
	cancel()
	if <-done == nil || p.close() == nil {
		t.Fatal("canceled route succeeded")
	}
}
func TestInheritedPacketInvalidContextBeforeAdopt(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	long, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	var calls atomic.Int32
	for _, ctx := range []context.Context{nil, context.Background(), canceled, long} {
		p, e := newInheritedPacket(ctx, inheritedPacketOps{adopt: func() (inheritedPacketHandle, error) { calls.Add(1); return nil, errClient }, mark: func(int) error { return nil }, closeFD: func(int) error { return nil }})
		if p != nil || e == nil {
			t.Fatal("invalid wall accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid wall acquired descriptor")
	}
}

func TestInheritedPacketPendingOriginalCloseJoins(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	raw := &packetIOTest{closed: make(chan struct{})}
	h := &inheritedHandleTest{raw: raw, bad: "close", entered: make(chan struct{}), release: make(chan struct{})}
	p, e := inheritedTest(t, ctx, h, nil)
	if e != nil {
		t.Fatal(e)
	}
	bound := make(chan error, 1)
	go func() { _, e := p.bind(identitiesTest()[0]); bound <- e }()
	<-h.entered
	cancel()
	done := make(chan error, 1)
	go func() { done <- p.close() }()
	runtime.GC()
	select {
	case <-done:
		t.Fatal("pending original close forgotten")
	default:
	}
	close(h.release)
	if <-bound == nil || <-done == nil {
		t.Fatal("late close revived")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	closes := 0
	for _, s := range h.events {
		if s == "close" {
			closes++
		}
	}
	if closes != 1 {
		t.Fatal("original close repeated")
	}
}
func TestInheritedPacketNilDuplicateIsUncertain(t *testing.T) {
	ctx, _ := packetContextTest(t)
	h := &inheritedHandleTest{}
	p, e := inheritedTest(t, ctx, h, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.bind(identitiesTest()[0]); e == nil || p.close() == nil {
		t.Fatal("nil duplicate became clean")
	}
	inheritedPacketRoots.Lock()
	_, held := inheritedPacketRoots.held[p.state]
	inheritedPacketRoots.Unlock()
	if !held {
		t.Fatal("uncertain acquisition released")
	}
}

func TestInheritedPacketNilAdoptionRetainsUncertainty(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, e := newInheritedPacket(ctx, inheritedPacketOps{adopt: func() (inheritedPacketHandle, error) { return nil, errClient }, mark: func(int) error { return nil }, closeFD: func(int) error { return nil }})
	if e == nil || p == nil || p.close() == nil {
		t.Fatal("indeterminate adoption clean")
	}
	inheritedPacketRoots.Lock()
	_, held := inheritedPacketRoots.held[p.state]
	delete(inheritedPacketRoots.held, p.state)
	inheritedPacketRoots.Unlock()
	if !held {
		t.Fatal("indeterminate adoption forgotten")
	}
}

func TestInheritedPacketEarlyCloseCannotAuthorizeWorker(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{closed: make(chan struct{})}
	p, e := inheritedTest(t, ctx, &inheritedHandleTest{raw: raw, closed: raw.closed}, nil)
	if e != nil {
		t.Fatal(e)
	}
	ep, e := p.bind(identitiesTest()[0])
	if e != nil {
		t.Fatal(e)
	}
	if ep.close() != nil {
		t.Fatal("close setup")
	}
	if p.guard("before-worker") == nil || p.close() == nil {
		t.Fatal("closed route authorized worker")
	}
}

func TestInheritedPacketFinalCloseRetainsEndpointDeadline(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{closed: make(chan struct{})}
	p, e := inheritedTest(t, ctx, &inheritedHandleTest{raw: raw, closed: raw.closed}, nil)
	if e != nil {
		t.Fatal(e)
	}
	ep, e := p.bind(identitiesTest()[0])
	if e != nil {
		t.Fatal(e)
	}
	tight, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if ep.bound(tight) != nil || ep.close() != nil {
		t.Fatal("shortened endpoint setup")
	}
	<-tight.Done()
	if p.close() == nil {
		t.Fatal("final descriptor cleanup renewed endpoint deadline")
	}
}
