// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestObserverFixtureChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "private-observer-fixture" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	var b [1]byte
	if n, e := os.Stdin.Read(b[:]); n != 0 || e != io.EOF {
		os.Exit(8)
	}
	if mode == "hold" {
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	if mode == "stderr" {
		_, _ = os.Stderr.WriteString("observer-private-canary")
		os.Exit(0)
	}
	if mode == "exit" {
		os.Exit(7)
	}
	frame := func(v map[string]any) {
		if json.NewEncoder(os.Stdout).Encode(v) != nil {
			os.Exit(9)
		}
	}
	if mode == "missing" {
		os.Exit(0)
	}
	pid := 5632
	if mode == "same-pid" {
		pid = 4321
	}
	frame(map[string]any{"backend_pid": pid, "kind": "ready"})
	if mode == "partial" {
		_, _ = os.Stdout.WriteString("{\"backend_present\":")
		os.Exit(0)
	}
	if mode == "extra" {
		pid := 5632
		if mode == "same-pid" {
			pid = 4321
		}
		frame(map[string]any{"backend_pid": pid, "kind": "ready"})
	}
	frame(map[string]any{"backend_present": mode == "present", "kind": "absent"})
	if mode != "no-closed" {
		frame(map[string]any{"kind": "closed"})
	}
	if mode == "trailing" {
		_, _ = os.Stdout.WriteString("{\"kind\":\"closed\"}\n")
	}
	os.Exit(0)
}
func observerFactoryTest(t *testing.T, mode string) hooks {
	t.Helper()
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	return defaults(func() (*exec.Cmd, error) {
		c := exec.Command(path, "-test.run=^TestObserverFixtureChild$", "--", "private-observer-fixture", mode)
		c.Dir = "/"
		c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
		return c, nil
	})
}

// Host fixtures use the production Arrival through startFramedClient. Delay
// their normal child's stdout observation until the real write returns and its
// commit (or failure) completes. start registers exactly one client before the
// synchronous command callback; capture it there before any reader can start.
// This changes only test scheduling, never production early-arrival rejection.
func committedFixtureHooksTest(h hooks) hooks {
	command, pipe, read := h.command, h.pipe, h.read
	var owner *client
	var stdout *os.File
	pipes := 0
	h.command = func() (*exec.Cmd, error) {
		roots.Lock()
		if len(roots.held) == 1 {
			for c := range roots.held {
				owner = c
			}
		}
		roots.Unlock()
		if owner == nil {
			return nil, errClient
		}
		return command()
	}
	h.pipe = func() (*os.File, *os.File, error) {
		r, w, err := pipe()
		if pipes == 1 {
			stdout = r
		}
		pipes++
		return r, w, err
	}
	h.read = func(f *os.File, b []byte) (int, error) {
		n, err := read(f, b)
		if f == stdout && n > 0 {
			owner.writeMu.Lock()
			//lint:ignore SA2001 This test-only barrier joins the real command write and commit before stdout observation.
			owner.writeMu.Unlock()
		}
		return n, err
	}
	return h
}

func fixtureHooksTest(t *testing.T) hostFixtureHooks {
	t.Helper()
	return hostFixtureHooks{synthetic: true, target: strings.Repeat("c", 64), identities: identitiesTest(), worker: func(_ context.Context, peer string) (hooks, error) {
		return committedFixtureHooksTest(factoryTest(t, "normal", peer)), nil
	}, observer: func(_ context.Context, _ string, pid int64) (hooks, error) {
		if pid != 4321 {
			t.Error("unbound worker PID")
		}
		return observerFactoryTest(t, "normal"), nil
	}, guard: func(string, string) error { return nil }, absence: func(pid int64) syscall.Errno {
		if pid != 5632 {
			t.Error("observer PID linkage")
		}
		return syscall.ESRCH
	}, bridgeClose: func() error { return nil }, teardown: func() error { return nil }}
}
func hostFixtureTest(t *testing.T, h hostFixtureHooks) *hostFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	f, e := newHostFixture(ctx, h)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if heldFixtureTest(f) {
			f.fail()
		}
		_, _ = f.finish()
		for _, a := range f.attempts {
			for _, c := range []*client{a.worker, a.observer} {
				if c != nil {
					clearTest(t, c)
				}
			}
		}
		fixtureRoots.Lock()
		delete(fixtureRoots.held, f)
		fixtureRoots.Unlock()
	})
	return f
}
func candidateTest(t *testing.T, r catalogroles.Result, e error) {
	t.Helper()
	if e != nil || len(r.Bytes) != 1005 || hex.EncodeToString(r.SHA256[:]) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
		t.Fatal("both-peer golden", e)
	}
}
func heldFixtureTest(f *hostFixture) bool {
	fixtureRoots.Lock()
	defer fixtureRoots.Unlock()
	_, ok := fixtureRoots.held[f]
	return ok
}
func TestFixtureBothPeersControllerOwnerObserverIntegration(t *testing.T) {
	h := fixtureHooksTest(t)
	var observers, absence, closed, teardowns atomic.Int32
	observer := h.observer
	h.observer = func(ctx context.Context, p string, pid int64) (hooks, error) {
		observers.Add(1)
		return observer(ctx, p, pid)
	}
	h.absence = func(pid int64) syscall.Errno {
		absence.Add(1)
		if pid != 5632 {
			t.Error("OS linkage")
		}
		return syscall.ESRCH
	}
	h.bridgeClose = func() error { closed.Add(1); return nil }
	h.teardown = func() error { teardowns.Add(1); return nil }
	f := hostFixtureTest(t, h)
	for _, peer := range []string{"aervium_runtime", "aervium_migrator"} {
		r, e := f.collect(f.ctx, peer)
		candidateTest(t, r, e)
		if !heldFixtureTest(f) {
			t.Fatal("peer released outer fixture")
		}
	}
	if observers.Load() != 2 || absence.Load() != 2 || closed.Load() != 2 || f.openings != 4 {
		t.Fatal("connection/controller counts")
	}
	result, e := f.finish()
	if e != nil || heldFixtureTest(f) || teardowns.Load() != 1 {
		t.Fatal("final teardown/release", e)
	}
	for _, r := range result {
		candidateTest(t, r, nil)
	}
	result[0].Bytes[0] = 'x'
	again, e := f.finish()
	if e != nil || !bytes.Equal(again[0].Bytes, result[1].Bytes) {
		t.Fatal("copied final result aliases")
	}
	for _, a := range f.attempts {
		if !a.bridge.complete() && a.bridge.ctx.Err() == nil {
			t.Fatal("incomplete route")
		}
		if a.bridge.counts != [2]int{7, 7} {
			t.Fatal("unexpected packet count")
		}
	}
}
func TestFixtureObserverFailuresRetainWholeFixture(t *testing.T) {
	for _, mode := range []string{"present", "same-pid", "missing", "partial", "extra", "no-closed", "trailing", "stderr", "exit", "factory", "OS-alive", "OS-denied", "source", "close"} {
		t.Run(mode, func(t *testing.T) {
			h := fixtureHooksTest(t)
			var calls atomic.Int32
			h.observer = func(_ context.Context, _ string, _ int64) (hooks, error) {
				calls.Add(1)
				if mode == "factory" {
					return hooks{}, errClient
				}
				selected := mode
				if strings.HasPrefix(mode, "OS-") || mode == "source" || mode == "close" {
					selected = "normal"
				}
				return observerFactoryTest(t, selected), nil
			}
			if mode == "OS-alive" {
				h.absence = func(int64) syscall.Errno { return 0 }
			}
			if mode == "OS-denied" {
				h.absence = func(int64) syscall.Errno { return syscall.EPERM }
			}
			if mode == "source" {
				h.guard = func(_ string, stage string) error {
					if stage == "after-observer-join" {
						return errClient
					}
					return nil
				}
			}
			if mode == "close" {
				h.bridgeClose = func() error { return errCleanup }
			}
			f := hostFixtureTest(t, h)
			r, e := f.collect(f.ctx, "aervium_runtime")
			if e != errCleanup || len(r.Bytes) != 0 {
				t.Fatal("observer failure published candidate", e)
			}
			select {
			case <-f.terminal:
			default:
				t.Fatal("missing independent failure status")
			}
			if _, e = f.collect(f.ctx, "aervium_runtime"); e == nil || calls.Load() != 1 || f.openings != 2 {
				t.Fatal("failure retried observer")
			}
			out, e := f.finish()
			if e != errCleanup || len(out[0].Bytes) != 0 || !heldFixtureTest(f) {
				t.Fatal("late cleanup released failed fixture")
			}
		})
	}
}
func TestFixtureOpeningOrderAndSecondPeerFailure(t *testing.T) {
	for _, mode := range []string{"second-peer", "out-of-order", "concurrent", "before-worker"} {
		t.Run(mode, func(t *testing.T) {
			h := fixtureHooksTest(t)
			if mode == "second-peer" {
				h.worker = func(_ context.Context, p string) (hooks, error) {
					selected := "normal"
					if p == "aervium_migrator" {
						selected = "exit"
					}
					h := factoryTest(t, selected, p)
					if selected == "normal" {
						h = committedFixtureHooksTest(h)
					}
					return h, nil
				}
			}
			if mode == "before-worker" {
				h.guard = func(string, string) error { return errClient }
			}
			f := hostFixtureTest(t, h)
			if mode == "second-peer" {
				r, e := f.collect(f.ctx, "aervium_runtime")
				candidateTest(t, r, e)
				_, e = f.collect(f.ctx, "aervium_migrator")
				if e == nil {
					t.Fatal("failed second peer")
				}
			} else if mode == "out-of-order" {
				if _, e := f.collect(f.ctx, "aervium_migrator"); e == nil {
					t.Fatal("wrong first peer")
				}
			} else if mode == "concurrent" {
				entered, release := make(chan struct{}), make(chan struct{})
				f.h.worker = func(_ context.Context, p string) (hooks, error) {
					close(entered)
					<-release
					return committedFixtureHooksTest(factoryTest(t, "normal", p)), nil
				}
				done := make(chan error, 1)
				go func() { _, e := f.collect(f.ctx, "aervium_runtime"); done <- e }()
				<-entered
				if _, e := f.collect(f.ctx, "aervium_runtime"); e == nil {
					t.Fatal("concurrent slot")
				}
				close(release)
				if <-done == nil {
					t.Fatal("concurrency revived first slot")
				}
			} else {
				if _, e := f.collect(f.ctx, "aervium_runtime"); e == nil {
					t.Fatal("source failure")
				}
			}
			result, e := f.finish()
			if e != errCleanup || len(result[0].Bytes) != 0 || !heldFixtureTest(f) {
				t.Fatal("partial fixture admitted")
			}
		})
	}
}
func TestFixtureHeldBridgeJoinAndIndependentTeardown(t *testing.T) {
	h := fixtureHooksTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	teardown := make(chan struct{})
	var once sync.Once
	h.bridgeClose = func() error { once.Do(func() { close(entered) }); <-release; return nil }
	h.teardown = func() error { close(teardown); return nil }
	f := hostFixtureTest(t, h)
	done := make(chan error, 1)
	go func() { _, e := f.collect(f.ctx, "aervium_runtime"); done <- e }()
	<-entered
	// Source/peer methods have completed, but Finish still owns a bridge close.
	f.fail()
	<-teardown
	runtime.GC()
	if !heldFixtureTest(f) {
		t.Fatal("GC lost held fixture")
	}
	select {
	case <-done:
		t.Fatal("Finish returned with unjoined bridge")
	default:
	}
	finished := make(chan error, 1)
	go func() { _, e := f.finish(); finished <- e }()
	select {
	case <-finished:
		t.Fatal("guest teardown substituted for host join")
	default:
	}
	close(release)
	if <-done != errCleanup || <-finished != errCleanup || !heldFixtureTest(f) {
		t.Fatal("late bridge join revived candidate")
	}
}
func TestFixtureEarlierDeadlineCoversObserver(t *testing.T) {
	h := fixtureHooksTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var seen time.Time
	h.observer = func(ctx context.Context, _ string, _ int64) (hooks, error) {
		seen, _ = ctx.Deadline()
		close(entered)
		<-release
		return observerFactoryTest(t, "normal"), nil
	}
	f := hostFixtureTest(t, h)
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	done := make(chan error, 1)
	go func() { _, e := f.collect(ctx, "aervium_runtime"); done <- e }()
	<-entered
	<-ctx.Done()
	<-f.terminal
	if seen.After(deadline) {
		t.Fatal("observer renewed caller deadline")
	}
	select {
	case <-done:
		t.Fatal("blocked observer factory lost ownership")
	default:
	}
	close(release)
	if <-done != errCleanup {
		t.Fatal("late observer factory success")
	}
	if f.openings != 2 {
		t.Fatal("expired observer replaced")
	}
}
func TestFixtureCanceledPermitAndSourceHold(t *testing.T) {
	for _, point := range []string{"permit", "source"} {
		t.Run(point, func(t *testing.T) {
			h := fixtureHooksTest(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			if point == "permit" {
				h.packet = func(d bridgeDirection, b []byte) []byte {
					if d == bridgeRoot && bytes.Contains(b, []byte("\"kind\":\"permitted\"")) {
						once.Do(func() { close(entered); <-release })
					}
					return b
				}
			} else {
				h.guard = func(_ string, s string) error {
					if s == "before-command" {
						once.Do(func() { close(entered); <-release })
					}
					return nil
				}
			}
			f := hostFixtureTest(t, h)
			done := make(chan error, 1)
			go func() { _, e := f.collect(f.ctx, "aervium_runtime"); done <- e }()
			<-entered
			f.fail()
			runtime.GC()
			if !heldFixtureTest(f) {
				t.Fatal("held method lost registry")
			}
			select {
			case <-done:
				t.Fatal("method returned before callback joined")
			default:
			}
			close(release)
			if <-done != errCleanup {
				t.Fatal("late callback revived collection")
			}
		})
	}
}
func TestFixtureFinalTeardownIsJoinedOnce(t *testing.T) {
	h := fixtureHooksTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	h.teardown = func() error { calls.Add(1); close(entered); <-release; return nil }
	f := hostFixtureTest(t, h)
	for _, p := range []string{"aervium_runtime", "aervium_migrator"} {
		r, e := f.collect(f.ctx, p)
		candidateTest(t, r, e)
	}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, e := f.finish(); done <- e }()
	}
	<-entered
	runtime.GC()
	if !heldFixtureTest(f) {
		t.Fatal("final fixture released before teardown")
	}
	select {
	case <-done:
		t.Fatal("early finish")
	default:
	}
	close(release)
	first, second := <-done, <-done
	if first != nil || second != nil || calls.Load() != 1 || heldFixtureTest(f) {
		t.Fatal("duplicate/unjoined teardown")
	}
}
func TestObserverIndependentCanonicalAndByteLimits(t *testing.T) {
	valid := []byte("{\"backend_pid\":5632,\"kind\":\"ready\"}\n{\"backend_present\":false,\"kind\":\"absent\"}\n{\"kind\":\"closed\"}\n")
	for split := 0; split <= len(valid); split++ {
		o := &observerArrival{}
		a, e := o.Observe(valid[:split])
		if e != nil {
			t.Fatal(e)
		}
		b, e := o.Observe(valid[split:])
		if e != nil || !bytes.Equal(append(a, b...), valid) || o.EOF() != nil || !o.Complete() {
			t.Fatal("fragmented observer")
		}
	}
	for _, b := range [][]byte{[]byte("{}\n"), bytes.Replace(valid, []byte("false"), []byte("true"), 1), append(append([]byte(nil), valid...), '{'), bytes.Replace(valid, []byte("5632"), []byte("0"), 1), bytes.Replace(valid, []byte("false"), []byte("null"), 1)} {
		o := &observerArrival{}
		_, e := o.Observe(b)
		if e == nil && o.EOF() == nil {
			t.Fatal("malformed observer accepted")
		}
	}
	o := &observerArrival{}
	o.bytes = 1536 - len(valid)
	if _, e := o.Observe(valid); e != nil || o.bytes != 1536 || o.EOF() != nil {
		t.Fatal("synthetic inclusive lifetime arithmetic")
	}
	o = &observerArrival{}
	o.bytes = 1536 - len(valid) + 1
	if _, e := o.Observe(valid); e != errClient {
		t.Fatal("one-over lifetime")
	}
}

func TestHostGuestChild(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-1] != "private-host-guest" {
		return
	}
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
	os.Exit(0)
}
func TestFixtureGuestWaitCannotJoinHeldHostFactory(t *testing.T) {
	// A real host process stands in for the guest lifetime. It is not a VM or
	// native server/socket/key proof. Parent EOF+Wait is independently confirmed.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	h := fixtureHooksTest(t)
	entered, release, guestReady, guestJoined := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var guest *exec.Cmd
	var writer *os.File
	h.worker = func(_ context.Context, p string) (hooks, error) {
		close(entered)
		<-release
		return committedFixtureHooksTest(factoryTest(t, "normal", p)), nil
	}
	h.teardown = func() error {
		<-guestReady
		if writer.Close() != nil {
			return errCleanup
		}
		e := guest.Wait()
		close(guestJoined)
		return e
	}
	f, e := newHostFixture(ctx, h)
	if e != nil {
		t.Fatal(e)
	}
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	writer = w
	guest = exec.Command(path, "-test.run=^TestHostGuestChild$", "--", "private-host-guest")
	guest.Stdin = r
	guest.Dir = "/"
	guest.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	if guest.Start() != nil {
		t.Fatal("host guest start")
	}
	if r.Close() != nil {
		t.Fatal("parent guest stdin copy")
	}
	close(guestReady)
	t.Cleanup(func() { fixtureRoots.Lock(); delete(fixtureRoots.held, f); fixtureRoots.Unlock() })
	done := make(chan error, 1)
	go func() { _, e := f.collect(f.ctx, "aervium_runtime"); done <- e }()
	<-entered
	<-f.terminal
	<-guestJoined
	// The original outer deadline triggered teardown; actual guest Wait ended.
	// A still-running host factory must keep the outer root and finish held.
	finished := make(chan error, 1)
	go func() { _, e := f.finish(); finished <- e }()
	runtime.GC()
	if !heldFixtureTest(f) {
		t.Fatal("guest death released host obligation")
	}
	select {
	case <-finished:
		t.Fatal("guest Wait substituted for host callback join")
	default:
	}
	close(release)
	if <-done == nil || <-finished != errCleanup || !heldFixtureTest(f) {
		t.Fatal("late factory callback revived collection")
	}
}
func TestFixtureTeardownFailureRemainsTerminal(t *testing.T) {
	h := fixtureHooksTest(t)
	h.teardown = func() error { return errCleanup }
	f := hostFixtureTest(t, h)
	for _, p := range []string{"aervium_runtime", "aervium_migrator"} {
		r, e := f.collect(f.ctx, p)
		candidateTest(t, r, e)
	}
	if r, e := f.finish(); e != errCleanup || len(r[0].Bytes) != 0 || !heldFixtureTest(f) {
		t.Fatal("teardown error admitted fixture")
	}
	select {
	case <-f.terminal:
	default:
		t.Fatal("teardown failure not reported")
	}
}
func TestFixtureInvalidNativeOrCredentialAdmission(t *testing.T) {
	for _, mode := range []string{"native", "root-peer", "same-peer", "missing-group", "invalid-target", "nil-guard"} {
		h := fixtureHooksTest(t)
		switch mode {
		case "native":
			h.synthetic = false
		case "root-peer":
			h.identities[1].uid = 0
			h.identities[1].euid = 0
		case "same-peer":
			h.identities[2].uid = h.identities[1].uid
			h.identities[2].euid = h.identities[1].euid
		case "missing-group":
			h.identities[1].groups = []uint32{1004}
		case "invalid-target":
			h.target = strings.Repeat("C", 64)
		case "nil-guard":
			h.guard = nil
		}
		if f, e := newHostFixture(context.Background(), h); f != nil || e != errClient {
			t.Fatal("supplied metadata granted admission", mode)
		}
	}
}

// Construct one private host attempt directly to exercise an earlier Query
// context through Session -> Owner -> permit, rather than shortening Collect.
func manualOwnerTest(t *testing.T) (*hostFixture, *fixtureAttempt, *fixtureOwner, *catalogworker.Session) {
	t.Helper()
	f := hostFixtureTest(t, fixtureHooksTest(t))
	work, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	a := &fixtureAttempt{f: f, ctx: work, cancel: cancel, peer: "aervium_runtime", done: make(chan struct{})}
	a.deadline, _ = work.Deadline()
	id, e := freshID()
	if e != nil {
		t.Fatal(e)
	}
	a.bridge, e = newHostBridge(work, bridgeBinding{fixture: f.id, attempt: id, peer: "runtime", target: f.h.target}, [2]bridgeIdentity{f.h.identities[0], f.h.identities[1]})
	if e != nil {
		t.Fatal(e)
	}
	if e = a.bridge.message(bridgeRoot, "admit", map[string]any{"deadline_unix_ns": a.deadline.UnixNano(), "target_sha256": f.h.target}); e != nil {
		t.Fatal(e)
	}
	f.mu.Lock()
	f.active = a
	f.attempts = append(f.attempts, a)
	f.openings = 1
	f.mu.Unlock()
	a.watch(work, nil)
	a.watch(f.ctx, nil)
	a.worker, e = startFramedClient(work, committedFixtureHooksTest(factoryTest(t, "normal", a.peer)))
	if e != nil {
		t.Fatal(e)
	}
	o := &fixtureOwner{attempt: a}
	s, e := catalogworker.New(work, o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close(); a.end(); f.mu.Lock(); f.active = nil; f.mu.Unlock() })
	return f, a, o, s
}
func TestFixtureEarlierQueryPermitRemainsTerminal(t *testing.T) {
	f, a, _, s := manualOwnerTest(t)
	query, cancel := context.WithTimeout(f.ctx, 200*time.Millisecond)
	defer cancel()
	d, _ := query.Deadline()
	sql, _ := catalogroles.QueryText(0)
	rows, e := s.Query(query, sql)
	if e != nil {
		t.Fatal("initial query", e)
	}
	if e = rows.Close(); e != nil {
		t.Fatal(e)
	}
	a.bridge.mu.Lock()
	bound, command := a.bridge.deadline, a.bridge.command
	a.bridge.mu.Unlock()
	if bound.After(d) || command != 1 {
		t.Fatal("Query deadline not acknowledged before command")
	}
	<-query.Done()
	<-f.terminal
	if s.Close() == nil || !heldFixtureTest(f) || f.openings != 1 {
		t.Fatal("expired Query released or observed fixture")
	}
}
func TestFixtureFinishMetadataCannotReplaceProof(t *testing.T) {
	for _, mode := range []string{"pid", "grace"} {
		t.Run(mode, func(t *testing.T) {
			f, _, o, _ := manualOwnerTest(t)
			pid, grace := int64(4321), true
			if mode == "pid" {
				pid++
			} else {
				grace = false
			}
			first, second := o.Finish(f.ctx, pid, grace), o.Finish(f.ctx, 4321, true)
			if first != errCleanup || second != errCleanup || f.openings != 1 || !heldFixtureTest(f) {
				t.Fatal("supplied metadata or copied Finish revived authority")
			}
		})
	}
}
