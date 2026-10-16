// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Host records and credential bytes are synthetic; only the worker is a real
// joined host subprocess. These tests do not establish installed authority.
func bootstrapTest(t *testing.T, ctx context.Context, p *packetEndpoint, guard func(context.Context, string) error) *childBootstrap {
	t.Helper()
	ids := identitiesTest()
	b := dialogueBindingTest()
	if guard == nil {
		guard = func(context.Context, string) error { return nil }
	}
	s, e := newChildBootstrap(ctx, p, b.peer, b.target, [2]bridgeIdentity{ids[0], ids[1]}, guard)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		s.state.fail()
		_ = s.close()
		childBootstrapRoots.Lock()
		delete(childBootstrapRoots.held, s.state)
		childBootstrapRoots.Unlock()
		if w := s.state.wire; w != nil {
			dialogueRoots.Lock()
			delete(dialogueRoots.held, w.state)
			dialogueRoots.Unlock()
		}
	})
	return s
}
func firstRecordTest(ctx context.Context, observer bool) []byte {
	d, _ := ctx.Deadline()
	b := dialogueBindingTest()
	v := map[string]any{"kind": "admit", "seq": 0, "fixture_id": b.fixture, "attempt_id": b.attempt, "peer": b.peer, "target_sha256": b.target, "deadline_unix_ns": d.UnixNano()}
	if observer {
		v["backend_pid"] = 4321
	}
	bts, _ := json.Marshal(v)
	return append(bts, '\n')
}
func TestChildBootstrapOwnerRealWorker(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	s := bootstrapTest(t, ctx, ps[1], nil)
	ids := identitiesTest()
	root, e := newPacketDialogue(ctx, ps[0], bridgeRoot, dialogueBindingTest(), [2]bridgeIdentity{ids[0], ids[1]}, func(context.Context, string) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- root.runRoot(func(context.Context, int64) error { return nil }) }()
	o, e := s.owner(packetFactoryTest(t, "normal"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := collectPacketTest(ctx, o)
	rootErr := <-done
	if e != nil || rootErr != nil || string(r.Bytes) != rootProbeRole || fmt.Sprintf("%x", r.SHA256) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
		t.Fatal("host worker/admission", e, rootErr)
	}
	copyS := *s
	if copyS.close() != nil || s.close() != nil {
		t.Fatal("successful cleanup")
	}
	for _, p := range ps {
		if p.counts != [2]int{7, 7} {
			t.Fatal("first admit reset or charged twice", p.counts)
		}
	}
	childBootstrapRoots.Lock()
	_, held := childBootstrapRoots.held[s.state]
	childBootstrapRoots.Unlock()
	if held {
		t.Fatal("successful join held")
	}
}
func TestChildBootstrapObserverOneShot(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	s := bootstrapTest(t, ctx, ps[1], nil)
	if sendObserverAdmission(ctx, ps[0], dialogueBindingTest(), 4321) != nil {
		t.Fatal("send")
	}
	called := 0
	if s.observe(func(work context.Context, pid int64) error {
		called++
		if pid != 4321 || !liveContext(work) {
			t.Error("unbound observer")
		}
		return nil
	}) != nil || called != 1 || s.close() != nil {
		t.Fatal("one shot")
	}
	if ps[1].counts != [2]int{1, 0} || !ps[1].readEOF {
		t.Fatal("extra response or missing EOF")
	}
}
func TestChildBootstrapRejectFirstBeforeFactory(t *testing.T) {
	for _, mode := range []string{"kind", "seq", "fixture", "attempt", "peer", "target", "deadline", "expired", "extra", "missing", "duplicate", "trailing", "foreign-creds", "no-creds", "rights", "empty", "observer-pid", "observer-extra-record", "EOF", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			ps, raw := dialoguePairTest(t, ctx)
			s := bootstrapTest(t, ctx, ps[1], nil)
			observer := strings.HasPrefix(mode, "observer-")
			data := firstRecordTest(ctx, observer)
			var v map[string]json.RawMessage
			if json.Unmarshal(data, &v) != nil {
				t.Fatal("producer")
			}
			switch mode {
			case "kind":
				v["kind"] = json.RawMessage(`"opened"`)
			case "seq":
				v["seq"] = json.RawMessage(`1`)
			case "fixture":
				v["fixture_id"] = json.RawMessage(`"bad"`)
			case "attempt":
				v["attempt_id"] = json.RawMessage(`"bad"`)
			case "peer":
				v["peer"] = json.RawMessage(`"migrator"`)
			case "target":
				v["target_sha256"] = json.RawMessage(`"` + strings.Repeat("d", 64) + `"`)
			case "deadline":
				v["deadline_unix_ns"] = json.RawMessage(fmt.Sprint(time.Now().Add(time.Hour).UnixNano()))
			case "expired":
				v["deadline_unix_ns"] = json.RawMessage(`1`)
			case "extra":
				v["unknown"] = json.RawMessage(`0`)
			case "missing":
				delete(v, "attempt_id")
			case "observer-pid":
				v["backend_pid"] = json.RawMessage(`2147483648`)
			}
			data, _ = json.Marshal(v)
			data = append(data, '\n')
			switch mode {
			case "duplicate":
				data = append([]byte(`{"seq":0,`), data[1:]...)
			case "trailing":
				data = append(data, []byte(` {}`)...)
			case "empty":
				data = nil
			}
			r := packetRecordTest{data: data, control: credentialsTest(identitiesTest()[0]), flags: packetEOR}
			if mode == "foreign-creds" {
				r.control = credentialsTest(identitiesTest()[1])
			}
			if mode == "no-creds" {
				r.control = nil
			}
			if mode == "rights" {
				r.control = rightsTest(77)
			}
			if mode == "EOF" {
				r = packetRecordTest{err: io.EOF}
			}
			raw[1].in <- r
			if observer {
				raw[1].in <- r
			} else if mode == "cancel" {
				cancel()
			}
			called := 0
			factory := func(context.Context) (*client, error) { called++; return nil, errClient }
			var e error
			if observer {
				e = s.observe(func(context.Context, int64) error { called++; return nil })
			} else {
				_, e = s.owner(factory)
			}
			if e == nil || called != 0 {
				t.Fatal("bad input reached factory", e, called)
			}
			if _, e = s.owner(factory); e == nil || called != 0 {
				t.Fatal("failed entry retried")
			}
			if s.close() == nil {
				t.Fatal("failed entry became clean")
			}
		})
	}
}
func TestChildBootstrapPendingGuardRetained(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	entered, release := make(chan struct{}), make(chan struct{})
	s := bootstrapTest(t, ctx, ps[1], func(context.Context, string) error { close(entered); <-release; return nil })
	var calls atomic.Int32
	done := make(chan error, 1)
	go func() {
		_, e := s.owner(func(context.Context) (*client, error) { calls.Add(1); return nil, errClient })
		done <- e
	}()
	<-entered
	copyS := *s
	closed := make(chan error, 1)
	cancel()
	go func() { closed <- copyS.close() }()
	runtime.GC()
	childBootstrapRoots.Lock()
	_, held := childBootstrapRoots.held[s.state]
	childBootstrapRoots.Unlock()
	if !held {
		t.Fatal("pending guard lost")
	}
	select {
	case <-closed:
		t.Fatal("close fabricated join")
	default:
	}
	close(release)
	if <-done == nil || <-closed == nil || calls.Load() != 0 {
		t.Fatal("late guard revived")
	}
}
func TestChildBootstrapDeadlineAndSingleUse(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, raw := dialoguePairTest(t, ctx)
	s := bootstrapTest(t, ctx, ps[1], nil)
	// A shorter root deadline is retained in the observer callback.
	tight, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	raw[1].in <- packetRecordTest{data: firstRecordTest(tight, true), control: credentialsTest(identitiesTest()[0]), flags: packetEOR}
	raw[1].in <- packetRecordTest{err: io.EOF}
	d, _ := tight.Deadline()
	if s.observe(func(work context.Context, _ int64) error {
		got, _ := work.Deadline()
		if got.UnixNano() > d.UnixNano() {
			t.Error("renewed")
		}
		return nil
	}) != nil {
		t.Fatal("tight admit")
	}
	called := false
	copyS := *s
	if copyS.observe(func(context.Context, int64) error { called = true; return nil }) == nil || called || s.close() == nil {
		t.Fatal("entry reused")
	}
}
func TestChildBootstrapClosePendingReceive(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	entered := make(chan struct{})
	s := bootstrapTest(t, ctx, ps[1], func(_ context.Context, stage string) error {
		if stage == "before-first-admit" {
			close(entered)
		}
		return nil
	})
	done := make(chan error, 1)
	go func() {
		_, e := s.owner(func(context.Context) (*client, error) { t.Error("early factory"); return nil, errClient })
		done <- e
	}()
	<-entered
	if s.close() == nil || <-done == nil {
		t.Fatal("pending receive revived")
	}
}

func TestChildBootstrapPendingFactoryCannotRevive(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	ps, raw := dialoguePairTest(t, ctx)
	s := bootstrapTest(t, ctx, ps[1], nil)
	raw[1].in <- packetRecordTest{data: firstRecordTest(ctx, false), control: credentialsTest(identitiesTest()[0]), flags: packetEOR}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, e := s.owner(func(context.Context) (*client, error) { close(entered); <-release; return nil, errClient })
		done <- e
	}()
	<-entered
	cancel()
	closed := make(chan error, 1)
	go func() { closed <- s.close() }()
	runtime.GC()
	childBootstrapRoots.Lock()
	_, held := childBootstrapRoots.held[s.state]
	childBootstrapRoots.Unlock()
	if !held {
		t.Fatal("pending factory released")
	}
	select {
	case <-closed:
		t.Fatal("unreturned factory joined")
	default:
	}
	close(release)
	if <-done == nil || <-closed == nil {
		t.Fatal("late factory revived")
	}
}
func TestChildBootstrapNilFactoryConsumesEntry(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	s := bootstrapTest(t, ctx, ps[1], nil)
	if _, e := s.owner(nil); e == nil {
		t.Fatal("nil factory accepted")
	}
	called := false
	if _, e := s.owner(func(context.Context) (*client, error) { called = true; return nil, errClient }); e == nil || called {
		t.Fatal("entry retried")
	}
}
func TestPacketOwnerDuplicateStartCannotLaunch(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, raw := dialoguePairTest(t, ctx)
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	raw[1].in <- packetRecordTest{data: firstRecordTest(ctx, false), control: credentialsTest(identitiesTest()[0]), flags: packetEOR}
	called := 0
	factory := func(context.Context) (*client, error) { called++; return nil, errClient }
	o, _ := startPacketOwner(ws[1], factory)
	_ = o.Finish(ctx, 0, false)
	o, e := startPacketOwner(ws[1], factory)
	if e == nil || called != 1 {
		t.Fatal("second worker factory")
	}
	_ = o.Finish(ctx, 0, false)
}

func TestChildBootstrapPendingObserverJoins(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	s := bootstrapTest(t, ctx, ps[1], nil)
	if sendObserverAdmission(ctx, ps[0], dialogueBindingTest(), 4321) != nil {
		t.Fatal("send")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.observe(func(context.Context, int64) error { close(entered); <-release; return nil })
	}()
	<-entered
	cancel()
	closed := make(chan error, 1)
	go func() { closed <- s.close() }()
	runtime.GC()
	select {
	case <-closed:
		t.Fatal("pending observer forgot join")
	default:
	}
	close(release)
	if <-done == nil || <-closed == nil {
		t.Fatal("late observer revived")
	}
}
func TestChildBootstrapRequiresFreshExpectedRoot(t *testing.T) {
	for _, mode := range []string{"groups", "euid", "foreign-endpoint", "reused", "peer", "target", "no-wall"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			ps, _ := dialoguePairTest(t, ctx)
			ids := identitiesTest()
			b := dialogueBindingTest()
			ep := ps[1]
			switch mode {
			case "groups":
				ids[0].groups = []uint32{0, 1}
			case "euid":
				ids[0].euid = 1
			case "foreign-endpoint":
				ep = ps[0]
			case "reused":
				if ep.send(ctx, []byte("x")) != nil {
					t.Fatal("setup")
				}
			case "peer":
				b.peer = "writer"
			case "target":
				b.target = "bad"
			case "no-wall":
				ctx = context.Background()
			}
			p, e := newChildBootstrap(ctx, ep, b.peer, b.target, [2]bridgeIdentity{ids[0], ids[1]}, func(context.Context, string) error { return nil })
			if p != nil || e == nil {
				t.Fatal("invalid admission constructor")
			}
		})
	}
}

func TestChildBootstrapInheritedComposition(t *testing.T) {
	for _, mode := range []string{"owner", "observer"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			a, b := make(chan packetRecordTest, 9), make(chan packetRecordTest, 9)
			c, d := make(chan struct{}), make(chan struct{})
			ids := identitiesTest()
			rr := &dialogueIOTest{in: a, out: b, closed: c, otherClosed: d, id: ids[0]}
			cr := &dialogueIOTest{in: b, out: a, closed: d, otherClosed: c, id: ids[1]}
			root, e := ownPacketEndpoint(ctx, rr, ids[1], func(int) error { return nil }, func(int) error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { _ = root.close(); packetRoots.Lock(); delete(packetRoots.held, root); packetRoots.Unlock() })
			held, e := inheritedTest(t, ctx, &inheritedHandleTest{raw: cr, closed: cr.closed}, nil)
			if e != nil {
				t.Fatal(e)
			}
			child, e := held.bind(ids[0])
			if e != nil {
				t.Fatal(e)
			}
			s := bootstrapTest(t, ctx, child, func(_ context.Context, stage string) error { return held.guard(stage) })
			if mode == "owner" {
				w, e := newPacketDialogue(ctx, root, bridgeRoot, dialogueBindingTest(), [2]bridgeIdentity{ids[0], ids[1]}, func(context.Context, string) error { return nil })
				if e != nil {
					t.Fatal(e)
				}
				done := make(chan error, 1)
				go func() { done <- w.runRoot(func(context.Context, int64) error { return nil }) }()
				o, e := s.owner(packetFactoryTest(t, "normal"))
				if e != nil {
					t.Fatal(e)
				}
				_, e = collectPacketTest(ctx, o)
				re := <-done
				if e != nil || re != nil {
					t.Fatal("inherited Owner composition", e, re)
				}
			} else {
				if sendObserverAdmission(ctx, root, dialogueBindingTest(), 4321) != nil || s.observe(func(context.Context, int64) error { return nil }) != nil {
					t.Fatal("inherited observer composition")
				}
			}
			if s.close() != nil || held.guard("final-dialogue") != nil || held.close() != nil {
				t.Fatal("actual endpoint close and final inherited guard")
			}
		})
	}
}

func TestChildBootstrapTighterDeadlineSurvivesProtocolCompletion(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	s := bootstrapTest(t, ctx, ps[1], nil)
	tight, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if sendObserverAdmission(tight, ps[0], dialogueBindingTest(), 4321) != nil || s.observe(func(context.Context, int64) error { return nil }) != nil {
		t.Fatal("observer setup")
	}
	<-tight.Done() // protocol/endpoint success cannot restore the wider original wall
	if s.close() == nil {
		t.Fatal("final close renewed the shortened attempt")
	}
	childBootstrapRoots.Lock()
	_, held := childBootstrapRoots.held[s.state]
	childBootstrapRoots.Unlock()
	if !held {
		t.Fatal("late final cleanup lost failure")
	}
}
