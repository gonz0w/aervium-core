// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
)

// Independent in-memory record transport; credentials are explicitly synthetic
// FreeBSD bytes, not actual SCM_CREDS2. Each endpoint and machine is distinct.
type dialogueIOTest struct {
	shutdownEntered, shutdownRelease chan struct{}
	in, out                          chan packetRecordTest
	closed, otherClosed              chan struct{}
	once                             sync.Once
	mu                               sync.Mutex
	sent                             [][]byte
	id                               bridgeIdentity
	mutate                           func([]byte) []byte
	shutdownErr, closeErr            error
	closeEntered, closeRelease       chan struct{}
}

func (i *dialogueIOTest) receive(b, c []byte) (int, int, int, error) {
	var r packetRecordTest
	select {
	case r = <-i.in:
	default:
		select {
		case r = <-i.in:
		case <-i.closed:
			return 0, 0, 0, io.ErrClosedPipe
		case <-i.otherClosed:
			select {
			case r = <-i.in:
			default:
				return 0, 0, 0, io.ErrClosedPipe
			}
		}
	}
	return copy(b, r.data), copy(c, r.control), r.flags, r.err
}
func (i *dialogueIOTest) send(b []byte) (int, error) {
	data := bytes.Clone(b)
	if i.mutate != nil {
		data = i.mutate(data)
	}
	i.mu.Lock()
	i.sent = append(i.sent, bytes.Clone(data))
	i.mu.Unlock()
	select {
	case i.out <- packetRecordTest{data: data, control: credentialsTest(i.id), flags: packetEOR}:
		return len(b), nil
	case <-i.closed:
		return 0, io.ErrClosedPipe
	case <-i.otherClosed:
		return 0, io.ErrClosedPipe
	}
}
func (*dialogueIOTest) deadline(time.Time) error { return nil }
func (i *dialogueIOTest) shutdownWrite() error {
	if i.shutdownEntered != nil {
		close(i.shutdownEntered)
		<-i.shutdownRelease
	}
	if i.shutdownErr != nil {
		return i.shutdownErr
	}
	select {
	case i.out <- packetRecordTest{err: io.EOF}:
		return nil
	case <-i.closed:
		return io.ErrClosedPipe
	case <-i.otherClosed:
		return io.ErrClosedPipe
	}
}
func (i *dialogueIOTest) close() error {
	i.once.Do(func() {
		if i.closeEntered != nil {
			close(i.closeEntered)
		}
		if i.closeRelease != nil {
			<-i.closeRelease
		}
		close(i.closed)
	})
	return i.closeErr
}
func dialoguePairTest(t *testing.T, ctx context.Context) ([2]*packetEndpoint, [2]*dialogueIOTest) {
	t.Helper()
	a, b := make(chan packetRecordTest, 9), make(chan packetRecordTest, 9)
	c, d := make(chan struct{}), make(chan struct{})
	ids := identitiesTest()
	raw := [2]*dialogueIOTest{{in: a, out: b, closed: c, otherClosed: d, id: ids[0]}, {in: b, out: a, closed: d, otherClosed: c, id: ids[1]}}
	var ps [2]*packetEndpoint
	for j := range ps {
		p, e := ownPacketEndpoint(ctx, raw[j], ids[1-j], func(int) error { return nil }, func(int) error { return nil })
		if e != nil {
			t.Fatal(e)
		}
		ps[j] = p
		t.Cleanup(func() { _ = p.close(); packetRoots.Lock(); delete(packetRoots.held, p); packetRoots.Unlock() })
	}
	return ps, raw
}
func dialogueBindingTest() bridgeBinding {
	return bridgeBinding{strings.Repeat("a", 32), strings.Repeat("b", 32), "runtime", strings.Repeat("c", 64)}
}
func dialogueWiresTest(t *testing.T, ctx context.Context, ps [2]*packetEndpoint, guards [2]func(context.Context, string) error) [2]*packetDialogue {
	t.Helper()
	var wires [2]*packetDialogue
	ids := identitiesTest()
	for j := range wires {
		g := guards[j]
		if g == nil {
			g = func(context.Context, string) error { return nil }
		}
		w, e := newPacketDialogue(ctx, ps[j], bridgeDirection(j), dialogueBindingTest(), [2]bridgeIdentity{ids[0], ids[1]}, g)
		if e != nil {
			t.Fatal(e)
		}
		wires[j] = w
		t.Cleanup(func() {
			w.state.fail()
			_ = w.finish()
			dialogueRoots.Lock()
			delete(dialogueRoots.held, w.state)
			dialogueRoots.Unlock()
		}) // only after callers joined
	}
	return wires
}
func collectPacketTest(ctx context.Context, o *packetOwner) (catalogroles.Result, error) {
	s, e := catalogworker.New(ctx, o)
	if e != nil {
		if s != nil {
			_ = s.Close()
		} else {
			_ = o.Finish(ctx, 0, false)
		}
		return catalogroles.Result{}, e
	}
	return catalogroles.Collect(ctx, "aervium_runtime", s)
}
func packetFactoryTest(t *testing.T, mode string) func(context.Context) (*client, error) {
	return func(ctx context.Context) (*client, error) {
		return startFramedClient(ctx, factoryTest(t, mode, "aervium_runtime"))
	}
}
func TestPacketDialogueRealWorkerHandshake(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, raw := dialoguePairTest(t, ctx)
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	observed := 0
	rootDone := make(chan error, 1)
	go func() {
		rootDone <- ws[0].runRoot(func(work context.Context, pid int64) error {
			if pid != 4321 {
				t.Error("unbound ready PID")
			}
			if !liveContext(work) {
				t.Error("renewed observer")
			}
			observed++
			return nil
		})
	}()
	o, e := startPacketOwner(ws[1], packetFactoryTest(t, "normal"))
	if e != nil {
		t.Fatal(e)
	}
	copied := *o
	r, e := collectPacketTest(ctx, &copied)
	rootErr := <-rootDone
	if e != nil || rootErr != nil || observed != 1 || string(r.Bytes) != rootProbeRole || fmt.Sprintf("%x", r.SHA256) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
		t.Fatal("real worker/handshake/golden", e)
	}
	for j := range ws {
		m := ws[j].state.machine
		if m.phase != 6 || m.half != [2]bool{true, true} || m.counts != [2]int{7, 7} || m.failed {
			t.Fatal("independent phase incomplete")
		}
		if ps[j].counts != [2]int{7, 7} {
			t.Fatal("not seven each direction")
		}
		raw[j].mu.Lock()
		sent := append([][]byte(nil), raw[j].sent...)
		raw[j].mu.Unlock()
		if len(sent) != 7 {
			t.Fatal("packet count")
		}
		for seq, b := range sent {
			var v map[string]any
			if json.Unmarshal(b, &v) != nil || v["seq"] != float64(seq) {
				t.Fatal("sequence independent oracle")
			}
		}
	}
	if copied.Finish(ctx, 4321, true) != nil || o.Finish(ctx, 4321, true) != nil {
		t.Fatal("copy finish not shared")
	}
}
func TestPacketDialogueFaultsCannotObserveOrPublish(t *testing.T) {
	for _, mode := range []string{"wrong-target", "wrong-attempt", "wrong-seq", "wrong-command", "unknown-key", "early-owner-half", "worker-stderr", "worker-exit", "observer-failure", "source-failure", "close-failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			ps, raw := dialoguePairTest(t, ctx)
			var guards [2]func(context.Context, string) error
			if mode == "source-failure" {
				guards[1] = func(_ context.Context, stage string) error {
					if stage == "after-worker-join" {
						return errClient
					}
					return nil
				}
			}
			if mode == "close-failure" {
				raw[1].closeErr = io.ErrClosedPipe
			}
			switch mode {
			case "wrong-target":
				raw[0].mutate = func(b []byte) []byte {
					return bytes.Replace(b, []byte(strings.Repeat("c", 64)), []byte(strings.Repeat("d", 64)), 1)
				}
			case "wrong-attempt":
				raw[0].mutate = func(b []byte) []byte {
					return bytes.Replace(b, []byte(strings.Repeat("b", 32)), []byte(strings.Repeat("e", 32)), 1)
				}
			case "wrong-seq":
				raw[1].mutate = func(b []byte) []byte { return bytes.Replace(b, []byte(`"seq":0`), []byte(`"seq":1`), 1) }
			case "wrong-command":
				raw[0].mutate = func(b []byte) []byte { return bytes.Replace(b, []byte(`"command":"0"`), []byte(`"command":"1"`), 1) }
			case "unknown-key":
				raw[1].mutate = func(b []byte) []byte { return append([]byte(`{"alien":0,`), b[1:]...) }
			case "early-owner-half":
				raw[1].mutate = func(b []byte) []byte { raw[1].out <- packetRecordTest{err: io.EOF}; return b }
			}
			ws := dialogueWiresTest(t, ctx, ps, guards)
			calls := 0
			rd := make(chan error, 1)
			go func() {
				rd <- ws[0].runRoot(func(context.Context, int64) error {
					calls++
					if mode == "observer-failure" {
						return errCleanup
					}
					return nil
				})
			}()
			workerMode := "normal"
			if mode == "worker-stderr" {
				workerMode = "stderr"
			}
			if mode == "worker-exit" {
				workerMode = "exit"
			}
			o, e := startPacketOwner(ws[1], packetFactoryTest(t, workerMode))
			var r catalogroles.Result
			if e == nil {
				r, e = collectPacketTest(ctx, o)
			} else if o != nil {
				_ = o.Finish(ctx, 0, false)
			}
			if e == nil || len(r.Bytes) != 0 {
				t.Fatal("fault published candidate")
			}
			if <-rd == nil && mode != "close-failure" {
				t.Fatal("root fault passed")
			}
			if mode != "observer-failure" && mode != "close-failure" && calls != 0 {
				t.Fatal("early observer")
			}
			if o != nil && o.Finish(ctx, 4321, true) == nil {
				t.Fatal("failed Finish revived")
			}
			if o != nil && o.state.worker != nil {
				clearTest(t, o.state.worker)
			}
		})
	}
}
func TestPacketDialogueNoSpeculativeCommand(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, raw := dialoguePairTest(t, ctx)
	entered, release := make(chan struct{}), make(chan struct{})
	raw[0].mutate = func(b []byte) []byte {
		if bytes.Contains(b, []byte(`"command":"0"`)) {
			close(entered)
			<-release
		}
		return b
	}
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	rd := make(chan error, 1)
	go func() { rd <- ws[0].runRoot(func(context.Context, int64) error { return nil }) }()
	o, e := startPacketOwner(ws[1], packetFactoryTest(t, "normal"))
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, e := collectPacketTest(ctx, o); done <- e }()
	<-entered
	o.state.worker.mu.Lock()
	command := o.state.worker.command
	o.state.worker.mu.Unlock()
	if command != 0 {
		t.Fatal("stdin written before acknowledgement")
	}
	close(release)
	ownerErr, rootErr := <-done, <-rd
	if ownerErr != nil || rootErr != nil {
		t.Fatal("released handshake")
	}
}
func TestPacketDialogueObserverCallbackRetainedOnCancel(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	entered, release := make(chan struct{}), make(chan struct{})
	rd := make(chan error, 1)
	go func() {
		rd <- ws[0].runRoot(func(context.Context, int64) error { close(entered); <-release; return nil })
	}()
	o, e := startPacketOwner(ws[1], packetFactoryTest(t, "normal"))
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, e := collectPacketTest(ctx, o); done <- e }()
	<-entered
	cancel()
	runtime.GC()
	dialogueRoots.Lock()
	_, held := dialogueRoots.held[ws[0].state]
	dialogueRoots.Unlock()
	if !held {
		t.Fatal("lost callback custody")
	}
	joined := make(chan error, 1)
	go func() { joined <- ws[0].finish() }()
	select {
	case <-joined:
		t.Fatal("callback assumed joined")
	default:
	}
	close(release)
	rootErr, joinErr, ownerErr := <-rd, <-joined, <-done
	if rootErr == nil || joinErr == nil || ownerErr == nil {
		t.Fatal("late nil revived")
	}
	clearTest(t, o.state.worker)
}
func TestPacketDialogueShorterPermitSurvivesReturn(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	short, stop := context.WithTimeout(ctx, 60*time.Millisecond)
	work, cancel, e := ws[0].effective(short)
	if e != nil {
		t.Fatal(e)
	}
	d, _ := work.Deadline()
	cancel()
	stop()
	select {
	case <-ws[0].state.wallDone:
		t.Fatal("original wall replaced by query cancel")
	default:
	}
	deadline := time.After(time.Second)
	for {
		ws[0].state.mu.Lock()
		failed := ws[0].state.failed
		retained := ws[0].state.deadline
		ws[0].state.mu.Unlock()
		if failed {
			if !retained.Equal(d) {
				t.Fatal("renewed bound")
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("short timer removed")
		case <-time.After(time.Millisecond):
		}
	}
	if ws[0].finish() == nil {
		t.Fatal("deadline revived")
	}
}
func TestPacketDialoguePendingGuardAndClose(t *testing.T) {
	for _, mode := range []string{"guard", "close"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			ps, raw := dialoguePairTest(t, ctx)
			entered, release := make(chan struct{}), make(chan struct{})
			var guards [2]func(context.Context, string) error
			if mode == "guard" {
				guards[0] = func(_ context.Context, stage string) error {
					if stage == "before-send" {
						close(entered)
						<-release
					}
					return nil
				}
			} else {
				raw[0].closeEntered = entered
				raw[0].closeRelease = release
			}
			ws := dialogueWiresTest(t, ctx, ps, guards)
			call := make(chan error, 1)
			if mode == "guard" {
				go func() {
					d, _ := ctx.Deadline()
					call <- ws[0].send(ctx, "admit", map[string]any{"target_sha256": dialogueBindingTest().target, "deadline_unix_ns": d.UnixNano()})
				}()
			} else {
				go func() { ws[0].state.fail(); call <- errClient }()
			}
			<-entered
			cancel()
			done := make(chan error, 1)
			go func() { done <- ws[0].finish() }()
			runtime.GC()
			dialogueRoots.Lock()
			_, held := dialogueRoots.held[ws[0].state]
			dialogueRoots.Unlock()
			if !held {
				t.Fatal("lost pending obligation")
			}
			select {
			case <-done:
				t.Fatal("pending callback joined early")
			default:
			}
			close(release)
			if <-done == nil || <-call == nil {
				t.Fatal("late callback revived")
			}
		})
	}
}
func TestPacketDialogueInvalidConstruction(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	ids := identitiesTest()
	g := func(context.Context, string) error { return nil }
	for _, mode := range []string{"direction", "binding", "identity", "unbounded", "guard"} {
		local := bridgeRoot
		b := dialogueBindingTest()
		testctx := ctx
		guard := g
		expect := [2]bridgeIdentity{ids[0], ids[1]}
		switch mode {
		case "direction":
			local = 2
		case "binding":
			b.peer = "foreign"
		case "identity":
			expect[1].pid++
		case "unbounded":
			testctx = context.Background()
		case "guard":
			guard = nil
		}
		if w, e := newPacketDialogue(testctx, ps[0], local, b, expect, guard); e == nil || w != nil {
			t.Fatal("invalid constructor", mode)
		}
	}
}
func TestObserverPacketAdmissionIndependentVectors(t *testing.T) {
	for _, mode := range []string{"good", "pid", "target", "attempt", "seq", "extra", "renew", "missing-eof", "extra-packet"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			ps, raw := dialoguePairTest(t, ctx)
			b := dialogueBindingTest()
			d, _ := ctx.Deadline()
			v := map[string]any{"kind": "admit", "seq": 0, "fixture_id": b.fixture, "attempt_id": b.attempt, "peer": b.peer, "target_sha256": b.target, "backend_pid": 4321, "deadline_unix_ns": d.UnixNano()}
			switch mode {
			case "pid":
				v["backend_pid"] = 0
			case "target":
				v["target_sha256"] = strings.Repeat("d", 64)
			case "attempt":
				v["attempt_id"] = strings.Repeat("d", 32)
			case "seq":
				v["seq"] = 1
			case "extra":
				v["extra"] = 0
			case "renew":
				v["deadline_unix_ns"] = d.Add(time.Second).UnixNano()
			}
			var encoded bytes.Buffer
			if json.NewEncoder(&encoded).Encode(v) != nil {
				t.Fatal("independent oracle")
			}
			raw[1].in <- packetRecordTest{data: encoded.Bytes(), control: credentialsTest(raw[0].id), flags: packetEOR}
			if mode == "missing-eof" {
				raw[1].in <- packetRecordTest{err: io.ErrUnexpectedEOF}
			} else if mode == "extra-packet" {
				raw[1].in <- packetRecordTest{data: encoded.Bytes(), control: credentialsTest(raw[0].id), flags: packetEOR}
			} else {
				raw[1].in <- packetRecordTest{err: io.EOF}
			}
			work, cancel, pid, e := receiveObserverAdmission(ctx, ps[1], b)
			if mode == "good" {
				if e != nil || !liveContext(work) || pid != 4321 {
					t.Fatal("valid independent admission")
				}
				cancel()
			} else if e == nil || work != nil {
				t.Fatal("hostile observer admission")
			}
		})
	}
}
func TestObserverPacketSendAndNoResponse(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	b := dialogueBindingTest()
	if sendObserverAdmission(ctx, ps[0], b, 4321) != nil {
		t.Fatal("root observer admit")
	}
	work, cancel, pid, e := receiveObserverAdmission(ctx, ps[1], b)
	if e != nil {
		t.Fatal(e)
	}
	defer cancel()
	if !liveContext(work) || pid != 4321 || ps[0].counts != [2]int{0, 1} || ps[1].counts != [2]int{1, 0} {
		t.Fatal("observer acquired extra bridge traffic")
	}
}
func TestPacketDialogueConcurrentCopiesReject(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var calls atomic.Int32
	guards := [2]func(context.Context, string) error{func(_ context.Context, stage string) error {
		if stage == "before-send" {
			once.Do(func() { close(entered) })
			<-release
		}
		calls.Add(1)
		return nil
	}, nil}
	ws := dialogueWiresTest(t, ctx, ps, guards)
	copyWire := *ws[0]
	done := make(chan error, 1)
	go func() {
		d, _ := ctx.Deadline()
		done <- ws[0].send(ctx, "admit", map[string]any{"target_sha256": dialogueBindingTest().target, "deadline_unix_ns": d.UnixNano()})
	}()
	<-entered
	if copyWire.receive(ctx) == nil {
		t.Fatal("concurrent operation admitted")
	}
	close(release)
	if <-done == nil || copyWire.finish() == nil {
		t.Fatal("copy revived")
	}
	if calls.Load() != 1 {
		t.Fatal("unexpected guard work after failure")
	}
}

func TestPacketDialogueWaitAndOwnerEOFPrecedeObserver(t *testing.T) {
	for _, mode := range []string{"wait", "half"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			ps, raw := dialoguePairTest(t, ctx)
			entered, release := make(chan struct{}), make(chan struct{})
			if mode == "half" {
				raw[1].shutdownEntered = entered
				raw[1].shutdownRelease = release
			}
			ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
			var calls atomic.Int32
			rd := make(chan error, 1)
			go func() { rd <- ws[0].runRoot(func(context.Context, int64) error { calls.Add(1); return nil }) }()
			factory := packetFactoryTest(t, "normal")
			if mode == "wait" {
				factory = func(work context.Context) (*client, error) {
					h := factoryTest(t, "normal", "aervium_runtime")
					old := h.wait
					h.wait = func(c *exec.Cmd) (bool, error) { ok, e := old(c); close(entered); <-release; return ok, e }
					return startFramedClient(work, h)
				}
			}
			o, e := startPacketOwner(ws[1], factory)
			if e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { _, e := collectPacketTest(ctx, o); done <- e }()
			<-entered
			if calls.Load() != 0 {
				t.Fatal("observer before independent join/EOF")
			}
			close(release)
			ownerErr, rootErr := <-done, <-rd
			if ownerErr != nil || rootErr != nil || calls.Load() != 1 {
				t.Fatal("join release", ownerErr, rootErr)
			}
		})
	}
}
func TestPacketDialogueFactoryHeldBeforeWorkerAssignment(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	rd := make(chan error, 1)
	go func() { rd <- ws[0].runRoot(func(context.Context, int64) error { return nil }) }()
	entered, release := make(chan struct{}), make(chan struct{})
	od := make(chan *packetOwner, 1)
	go func() {
		o, _ := startPacketOwner(ws[1], func(work context.Context) (*client, error) {
			close(entered)
			<-release
			return startFramedClient(work, factoryTest(t, "normal", "aervium_runtime"))
		})
		od <- o
	}()
	<-entered
	cancel()
	runtime.GC()
	dialogueRoots.Lock()
	_, held := dialogueRoots.held[ws[1].state]
	dialogueRoots.Unlock()
	if !held {
		t.Fatal("pending factory lost")
	}
	select {
	case <-od:
		t.Fatal("factory return fabricated")
	default:
	}
	close(release)
	o := <-od
	if o.Finish(ctx, 0, false) == nil || <-rd == nil {
		t.Fatal("late Start revived")
	}
}
func TestPacketDialogueAcknowledgementTightensBothSides(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, raw := dialoguePairTest(t, ctx)
	short := time.Now().Add(2 * time.Second)
	raw[0].mutate = func(b []byte) []byte {
		if !bytes.Contains(b, []byte(`"command":"0"`)) {
			return b
		}
		var v map[string]any
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if d.Decode(&v) != nil {
			t.Error("independent ack")
		}
		v["deadline_unix_ns"] = short.UnixNano()
		var out bytes.Buffer
		_ = json.NewEncoder(&out).Encode(v)
		return out.Bytes()
	}
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	rd := make(chan error, 1)
	go func() { rd <- ws[0].runRoot(func(context.Context, int64) error { return nil }) }()
	o, e := startPacketOwner(ws[1], packetFactoryTest(t, "normal"))
	if e != nil {
		t.Fatal(e)
	}
	_, e = collectPacketTest(ctx, o)
	rootErr := <-rd
	if e != nil || rootErr != nil {
		t.Fatal(e, rootErr)
	}
	for _, w := range ws {
		if w.state.machine.deadline.UnixNano() != short.UnixNano() || w.state.deadline.UnixNano() != short.UnixNano() {
			t.Fatal("ack tightening lost")
		}
	}
}
func TestPacketDialogueTerminalFailureIsFixedAndOnce(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, raw := dialoguePairTest(t, ctx)
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	rd := make(chan error, 1)
	go func() {
		rd <- ws[0].runRoot(func(context.Context, int64) error { return fmt.Errorf("private-sql-key-canary") })
	}()
	o, e := startPacketOwner(ws[1], packetFactoryTest(t, "normal"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := collectPacketTest(ctx, o)
	rootErr := <-rd
	if e == nil || rootErr == nil || len(r.Bytes) != 0 {
		t.Fatal("failure published")
	}
	ws[0].terminate(ctx, "cleanup")
	raw[0].mu.Lock()
	sent := append([][]byte(nil), raw[0].sent...)
	raw[0].mu.Unlock()
	if len(sent) != 7 {
		t.Fatal("terminal slot count", len(sent))
	}
	var v map[string]any
	if json.Unmarshal(sent[6], &v) != nil || len(v) != 6 || v["kind"] != "failed" || v["code"] != "observation" || v["seq"] != float64(6) {
		t.Fatal("terminal grammar")
	}
	if bytes.Contains(bytes.Join(sent, nil), []byte("canary")) {
		t.Fatal("private error leak")
	}
	clearTest(t, o.state.worker)
}

func TestPacketDialogueCannotJoinWithoutRealWaitState(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	ws := dialogueWiresTest(t, ctx, ps, [2]func(context.Context, string) error{})
	var observed atomic.Int32
	rd := make(chan error, 1)
	go func() { rd <- ws[0].runRoot(func(context.Context, int64) error { observed.Add(1); return nil }) }()
	o, e := startPacketOwner(ws[1], func(work context.Context) (*client, error) {
		h := factoryTest(t, "normal", "aervium_runtime")
		old := h.wait
		h.wait = func(c *exec.Cmd) (bool, error) { _, e := old(c); c.ProcessState = nil; return true, e }
		return startFramedClient(work, h)
	})
	if e != nil {
		t.Fatal(e)
	}
	r, e := collectPacketTest(ctx, o)
	rootErr := <-rd
	if e == nil || rootErr == nil || len(r.Bytes) != 0 || observed.Load() != 0 {
		t.Fatal("callback boolean replaced actual Wait state")
	}
	clearTest(t, o.state.worker)
}
func TestObserverPacketInvalidSendIsSticky(t *testing.T) {
	ctx, _ := packetContextTest(t)
	ps, _ := dialoguePairTest(t, ctx)
	b := dialogueBindingTest()
	if sendObserverAdmission(ctx, ps[0], b, 0) == nil || sendObserverAdmission(ctx, ps[0], b, 4321) == nil || ps[0].close() == nil {
		t.Fatal("invalid sender resumed")
	}
}
