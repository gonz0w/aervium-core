// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type packetRecordTest struct {
	data, control []byte
	flags         int
	err           error
}
type packetIOTest struct {
	deadlineEntered, deadlineRelease             chan struct{}
	mu                                           sync.Mutex
	records                                      []packetRecordTest
	sent                                         [][]byte
	deadlines                                    []time.Time
	closed                                       chan struct{}
	entered, release, closeEntered, closeRelease chan struct{}
	once                                         sync.Once
	closeErr, sendErr, deadlineErr, shutdownErr  error
	partial                                      bool
}

func (i *packetIOTest) receive(b, o []byte) (int, int, int, error) {
	if i.entered != nil {
		close(i.entered)
		if i.release != nil {
			<-i.release
		} else {
			<-i.closed
		}
		return 0, 0, 0, io.ErrClosedPipe
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.records) == 0 {
		return 0, 0, 0, io.EOF
	}
	r := i.records[0]
	i.records = i.records[1:]
	return copy(b, r.data), copy(o, r.control), r.flags, r.err
}
func (i *packetIOTest) send(b []byte) (int, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.sent = append(i.sent, bytes.Clone(b))
	if i.partial {
		return len(b) - 1, nil
	}
	return len(b), i.sendErr
}
func (i *packetIOTest) deadline(d time.Time) error {
	i.mu.Lock()
	i.deadlines = append(i.deadlines, d)
	entered, release, err := i.deadlineEntered, i.deadlineRelease, i.deadlineErr
	i.mu.Unlock()
	if entered != nil {
		close(entered)
		<-release
	}
	return err
}
func (i *packetIOTest) shutdownWrite() error { return i.shutdownErr }
func (i *packetIOTest) close() error {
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
func ownPacketTest(t *testing.T, ctx context.Context, i *packetIOTest) *packetEndpoint {
	t.Helper()
	if i.closed == nil {
		i.closed = make(chan struct{})
	}
	p, e := ownPacketEndpoint(ctx, i, identitiesTest()[1], func(int) error { return nil }, func(int) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = p.close(); packetRoots.Lock(); delete(packetRoots.held, p); packetRoots.Unlock() }) // test-only release after all joins
	return p
}
func packetContextTest(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, c := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(c)
	return ctx, c
}
func validRecordTest(n int) packetRecordTest {
	return packetRecordTest{data: bytes.Repeat([]byte{'x'}, n), control: credentialsTest(identitiesTest()[1]), flags: 8}
}
func TestPacketEndpointExactBudgetsAndHalfClose(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{}
	for j := 0; j < 8; j++ {
		raw.records = append(raw.records, validRecordTest(1024))
	}
	p := ownPacketTest(t, ctx, raw)
	for j := 0; j < 8; j++ {
		b, e := p.receive(ctx)
		if e != nil || len(b) != 1024 {
			t.Fatal("exact receive", e)
		}
		if p.send(ctx, b) != nil {
			t.Fatal("exact send")
		}
	}
	if _, e := p.receive(ctx); e != io.EOF {
		t.Fatal("clean half EOF", e)
	}
	if p.shutdown(ctx) != nil || p.close() != nil {
		t.Fatal("joined halves")
	}
	if p.counts != [2]int{8, 8} || p.bytes != [2]int{8192, 8192} {
		t.Fatal("lifetime counters")
	}
	packetRoots.Lock()
	_, held := packetRoots.held[p]
	packetRoots.Unlock()
	if held {
		t.Fatal("confirmed local joins held")
	}
}
func TestPacketEndpointStickyRejects(t *testing.T) {
	for _, mode := range []string{"payload-over", "packet-over", "foreign-pid", "foreign-groups", "missing-credentials", "duplicate-credentials", "trunc", "control-trunc", "unknown-flags", "empty-record", "rights", "receive-error-rights", "send-over", "send-zero", "send-count", "partial-send", "send-error", "shutdown-error", "double-shutdown", "send-after-shutdown", "read-after-eof", "expired", "cancel-race"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			raw := &packetIOTest{records: []packetRecordTest{validRecordTest(4)}}
			p := ownPacketTest(t, ctx, raw)
			var e error
			closes := 0
			p.closeFD = func(int) error { closes++; return nil }
			switch mode {
			case "payload-over":
				raw.records[0] = validRecordTest(1025)
			case "packet-over":
				for j := 0; j < 8; j++ {
					raw.records = append(raw.records, validRecordTest(4))
				}
				for j := 0; j < 8; j++ {
					if _, e = p.receive(ctx); e != nil {
						t.Fatal(e)
					}
				}
			case "foreign-pid":
				id := identitiesTest()[1]
				id.pid++
				raw.records[0].control = credentialsTest(id)
			case "foreign-groups":
				id := identitiesTest()[1]
				id.groups = []uint32{1001}
				raw.records[0].control = credentialsTest(id)
			case "missing-credentials":
				raw.records[0].control = nil
			case "duplicate-credentials":
				raw.records[0].control = append(raw.records[0].control, raw.records[0].control...)
			case "trunc":
				raw.records[0].flags |= 16
			case "control-trunc":
				raw.records[0].flags |= 32
			case "unknown-flags":
				raw.records[0].flags |= 256
			case "empty-record":
				raw.records[0].data = nil
			case "rights", "receive-error-rights":
				raw.records[0].control = append(raw.records[0].control, rightsTest(21, 22)...)
				if mode == "receive-error-rights" {
					raw.records[0].err = io.ErrUnexpectedEOF
				}
			case "send-zero":
				e = p.send(ctx, nil)
			case "send-over":
				e = p.send(ctx, bytes.Repeat([]byte{'x'}, 1025))
			case "send-count":
				for j := 0; j < 8; j++ {
					if p.send(ctx, []byte{1}) != nil {
						t.Fatal("prefix")
					}
				}
				e = p.send(ctx, []byte{1})
			case "partial-send":
				raw.partial = true
				e = p.send(ctx, []byte{1})
			case "send-error":
				raw.sendErr = io.ErrClosedPipe
				e = p.send(ctx, []byte{1})
			case "shutdown-error":
				raw.shutdownErr = io.ErrClosedPipe
				e = p.shutdown(ctx)
			case "double-shutdown":
				if p.shutdown(ctx) != nil {
					t.Fatal("prefix")
				}
				e = p.shutdown(ctx)
			case "send-after-shutdown":
				if p.shutdown(ctx) != nil {
					t.Fatal("prefix")
				}
				e = p.send(ctx, []byte{1})
			case "read-after-eof":
				raw.records = nil
				if _, e = p.receive(ctx); e != io.EOF {
					t.Fatal("prefix")
				}
			case "expired", "cancel-race":
				cancel()
			}
			if !strings.HasPrefix(mode, "send") && mode != "partial-send" && !strings.Contains(mode, "shutdown") {
				_, e = p.receive(ctx)
			}
			if e == nil || e == io.EOF {
				t.Fatal("hostile input admitted")
			}
			if (mode == "rights" || mode == "receive-error-rights") && closes != 2 {
				t.Fatal("received descriptors skipped")
			}
			if p.send(ctx, []byte{1}) == nil || p.close() == nil {
				t.Fatal("failed endpoint revived")
			}
		})
	}
}

// These independent provider observations exercise existing rejection rules;
// they do not establish actual kernel short-read or empty-control semantics.
func TestPacketEndpointFragmentsAndControlOnlyNeverReadTail(t *testing.T) {
	for _, mode := range []string{"incomplete", "oversized-prefix", "control-only"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			prefix := validRecordTest(4)
			prefix.flags = 0
			switch mode {
			case "oversized-prefix":
				prefix.data = bytes.Repeat([]byte{'x'}, 1025)
			case "control-only":
				prefix.data = nil
			}
			tail := packetRecordTest{data: []byte{'x'}, flags: packetEOR}
			raw := &packetIOTest{records: []packetRecordTest{prefix, tail}}
			p := ownPacketTest(t, ctx, raw)
			for i := 0; i < 2; i++ {
				if b, e := p.receive(ctx); b != nil || e == nil || e == io.EOF {
					t.Fatal("partial/control-only input accepted or became clean EOF")
				}
			}
			raw.mu.Lock()
			remaining := len(raw.records)
			raw.mu.Unlock()
			p.mu.Lock()
			readEOF, failed, counts := p.readEOF, p.failed, p.counts
			p.mu.Unlock()
			if remaining != 1 || readEOF || !failed || counts != [2]int{} {
				t.Fatal("rejected prefix drained tail or acquired acceptance/EOF state")
			}
			if p.send(ctx, []byte{'x'}) == nil || p.close() == nil {
				t.Fatal("rejected route revived")
			}
			select {
			case <-raw.closed:
			default:
				t.Fatal("rejected route not closed")
			}
		})
	}
}

func TestPacketEndpointCallerCancelAndRetainedJoin(t *testing.T) {
	ctx, _ := packetContextTest(t)
	query, cancel := context.WithCancel(ctx)
	raw := &packetIOTest{entered: make(chan struct{}), release: make(chan struct{})}
	p := ownPacketTest(t, ctx, raw)
	done := make(chan error, 1)
	go func() { _, e := p.receive(query); done <- e }()
	<-raw.entered
	cancel()
	select {
	case <-raw.closed:
	case <-time.After(time.Second):
		t.Fatal("caller cancellation did not close I/O")
	}
	joined := make(chan error, 1)
	go func() { joined <- p.close() }()
	runtime.GC()
	packetRoots.Lock()
	_, held := packetRoots.held[p]
	packetRoots.Unlock()
	if !held {
		t.Fatal("lost blocked I/O custody")
	}
	select {
	case <-joined:
		t.Fatal("forced close substituted receive join")
	default:
	}
	close(raw.release)
	if <-done == nil || <-joined == nil {
		t.Fatal("late join revived failed attempt")
	}
}
func TestPacketEndpointOriginalCancelWakesReceive(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	raw := &packetIOTest{entered: make(chan struct{})}
	p := ownPacketTest(t, ctx, raw)
	done := make(chan error, 1)
	go func() { _, e := p.receive(ctx); done <- e }()
	<-raw.entered
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("canceled success")
		}
	case <-time.After(time.Second):
		t.Fatal("original watch stranded I/O")
	}
	if p.close() == nil {
		t.Fatal("cancel became successful cleanup")
	}
}
func TestPacketEndpointUncertainCloseHeldThroughGC(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{closeErr: io.ErrClosedPipe}
	p := ownPacketTest(t, ctx, raw)
	if p.close() == nil {
		t.Fatal("uncertain close passed")
	}
	runtime.GC()
	packetRoots.Lock()
	_, held := packetRoots.held[p]
	packetRoots.Unlock()
	if !held {
		t.Fatal("uncertain ownership lost")
	}
}
func TestPacketEndpointShorterDeadlineNeverRenews(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{}
	p := ownPacketTest(t, ctx, raw)
	query, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	d, _ := query.Deadline()
	if p.send(query, []byte{1}) != nil || p.send(ctx, []byte{2}) != nil {
		t.Fatal("send")
	}
	if !p.deadline.Equal(d) {
		t.Fatal("monotonic caller deadline renewed")
	}
	for _, v := range raw.deadlines[1:] {
		if v.After(d) {
			t.Fatal("raw deadline renewed")
		}
	}
}
func TestPacketEndpointCloseWaitsActualCloseAndWatch(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	raw := &packetIOTest{closeEntered: make(chan struct{}), closeRelease: make(chan struct{})}
	p := ownPacketTest(t, ctx, raw)
	cancel()
	<-raw.closeEntered
	done := make(chan error, 1)
	go func() { done <- p.close() }()
	select {
	case <-done:
		t.Fatal("close/watch not joined")
	default:
	}
	close(raw.closeRelease)
	if <-done == nil {
		t.Fatal("cancel revived")
	}
}
func TestPacketEndpointRetainsDetachedIdentityAndRedacts(t *testing.T) {
	ctx, _ := packetContextTest(t)
	id := identitiesTest()[1]
	raw := &packetIOTest{closed: make(chan struct{}), records: []packetRecordTest{validRecordTest(1)}}
	p, e := ownPacketEndpoint(ctx, raw, id, func(int) error { return nil }, func(int) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	defer p.close()
	id.groups[0] = 9999
	if _, e = p.receive(ctx); e != nil {
		t.Fatal("caller inventory changed expectation")
	}
	if fmt.Sprintf("%+v", p) != "[packet endpoint redacted]" || fmt.Sprintf("%#v", p) != "[packet endpoint redacted]" {
		t.Fatal("identity leak")
	}
}

func TestPacketEndpointShortBoundSurvivesOperationReturn(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{}
	p := ownPacketTest(t, ctx, raw)
	query, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	if p.send(query, []byte{1}) != nil {
		t.Fatal("send")
	}
	cancel() // canceling completed Query does not renew/remove its bound
	select {
	case <-raw.closed:
	case <-time.After(time.Second):
		t.Fatal("short attempt bound lost after operation")
	}
	if p.send(ctx, []byte{1}) == nil || p.close() == nil {
		t.Fatal("expired bound revived")
	}
}

// Full successful synthetic protocol crosses both bounded endpoint receive
// boundaries. Authentication still uses independent fixture bytes, NOT a kernel.
func TestPacketEndpointBridgeProtocolIntegration(t *testing.T) {
	m := bridgeTest(t)
	ctx := m.ctx
	rootRaw := &packetIOTest{}
	root := ownPacketTest(t, ctx, rootRaw)
	ownerIO := &packetIOTest{closed: make(chan struct{})}
	owner, e := ownPacketEndpoint(ctx, ownerIO, identitiesTest()[0], func(int) error { return nil }, func(int) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	defer owner.close()
	route := func(dir bridgeDirection, kind string, extra map[string]any) {
		b := packetTest(t, m, dir, kind, extra)
		sender, receiver, raw := owner, root, rootRaw
		if dir == bridgeRoot {
			sender, receiver, raw = root, owner, ownerIO
		}
		if sender.send(ctx, b) != nil {
			t.Fatal("send boundary")
		}
		raw.records = append(raw.records, packetRecordTest{data: b, control: credentialsTest(m.identities[dir]), flags: 8})
		received, e := receiver.receive(ctx)
		if e != nil || m.accept(dir, received, m.identities[dir]) != nil {
			t.Fatal("receive/phase boundary", e)
		}
	}
	route(bridgeRoot, "admit", map[string]any{"deadline_unix_ns": m.deadline.UnixNano(), "target_sha256": m.binding.target})
	route(bridgeOwner, "opened", map[string]any{"backend_pid": 4321})
	for _, c := range "0123C" {
		route(bridgeOwner, "permit", map[string]any{"command": string(c), "deadline_unix_ns": m.deadline.UnixNano()})
		route(bridgeRoot, "permitted", map[string]any{"command": string(c), "deadline_unix_ns": m.deadline.UnixNano()})
	}
	route(bridgeOwner, "joined", map[string]any{"backend_pid": 4321, "deadline_unix_ns": m.deadline.UnixNano()})
	if owner.shutdown(ctx) != nil {
		t.Fatal("owner half")
	}
	if _, e = root.receive(ctx); e != io.EOF || m.closeHalf(bridgeOwner) != nil {
		t.Fatal("owner EOF")
	}
	route(bridgeRoot, "observed", map[string]any{"backend_pid": 4321})
	if root.shutdown(ctx) != nil {
		t.Fatal("root half")
	}
	if _, e = owner.receive(ctx); e != io.EOF || m.closeHalf(bridgeRoot) != nil {
		t.Fatal("root EOF")
	}
	if !m.complete() || root.close() != nil || owner.close() != nil || root.counts != [2]int{7, 7} || owner.counts != [2]int{7, 7} {
		t.Fatal("missing both endpoint/machine joins")
	}
}

// Actual host descriptor closure fed through independently encoded FreeBSD bytes;
// this is NOT SCM_RIGHTS reception, kernel credentials or native leak evidence.
func TestPacketEndpointClosesActualHostDescriptors(t *testing.T) {
	ctx, _ := packetContextTest(t)
	files := make(map[int]*os.File)
	var fds []int
	for j := 0; j < 3; j++ {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		files[int(r.Fd())] = r
		fds = append(fds, int(r.Fd()))
	}
	raw := &packetIOTest{records: []packetRecordTest{validRecordTest(1)}}
	raw.records[0].control = append(raw.records[0].control, rightsTest(fds...)...)
	p := ownPacketTest(t, ctx, raw)
	p.mark = func(fd int) error { syscall.CloseOnExec(fd); return nil }
	p.closeFD = func(fd int) error { return files[fd].Close() }
	if _, e := p.receive(ctx); e == nil {
		t.Fatal("rights admitted")
	}
	for _, f := range files {
		if _, e := f.Stat(); e == nil {
			t.Fatal("host descriptor remained open")
		}
	}
	if p.close() == nil {
		t.Fatal("rights failure revived")
	}
}

func TestPacketEndpointCallerCancelDuringDeadlineProvider(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{}
	p := ownPacketTest(t, ctx, raw)
	raw.deadlineEntered = make(chan struct{})
	raw.deadlineRelease = make(chan struct{})
	query, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- p.send(query, []byte{1}) }()
	<-raw.deadlineEntered
	cancel()
	select {
	case <-raw.closed:
	case <-time.After(time.Second):
		t.Fatal("caller watch started after blocked provider")
	}
	joined := make(chan error, 1)
	go func() { joined <- p.close() }()
	runtime.GC()
	packetRoots.Lock()
	_, held := packetRoots.held[p]
	packetRoots.Unlock()
	if !held {
		t.Fatal("provider obligation lost")
	}
	select {
	case <-joined:
		t.Fatal("provider return assumed")
	default:
	}
	close(raw.deadlineRelease)
	if <-done == nil || <-joined == nil {
		t.Fatal("late provider revived")
	}
}
func TestPacketEndpointConcurrentReceiveRejectsAndJoins(t *testing.T) {
	ctx, _ := packetContextTest(t)
	raw := &packetIOTest{entered: make(chan struct{}), release: make(chan struct{})}
	p := ownPacketTest(t, ctx, raw)
	done := make(chan error, 1)
	go func() { _, e := p.receive(ctx); done <- e }()
	<-raw.entered
	if _, e := p.receive(ctx); e == nil {
		t.Fatal("concurrent receive admitted")
	}
	close(raw.release)
	if <-done == nil || p.close() == nil {
		t.Fatal("concurrent failure revived")
	}
}

// Synthetic independently set counters exercise the lifetime inequality; this
// is arithmetic evidence, not an observed >8192-byte native exchange.
func TestPacketEndpointLifetimeByteLimitIndependentOfCount(t *testing.T) {
	for _, dir := range []int{0, 1} {
		ctx, _ := packetContextTest(t)
		p := ownPacketTest(t, ctx, &packetIOTest{})
		p.bytes[dir] = 8191
		if p.account(dir, 1) != nil || p.account(dir, 1) == nil || p.close() == nil {
			t.Fatal("one-over lifetime bound admitted")
		}
	}
}
