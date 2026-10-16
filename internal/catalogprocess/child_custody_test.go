// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

type childCaptureTest struct {
	mu    sync.Mutex
	value childEntryObservation
	err   error
	hook  func()
}

func (c *childCaptureTest) capture(context.Context) (childEntryObservation, error) {
	c.mu.Lock()
	v, e, h := c.value, c.err, c.hook
	v.credentials.Groups = slices.Clone(v.credentials.Groups)
	c.mu.Unlock()
	if h != nil {
		h()
	}
	return v, e
}
func childObservationTest(ctx context.Context, seed installedSeed, kind, peer string) childEntryObservation {
	d, _ := ctx.Deadline()
	index := 1
	if peer == "migrator" {
		index = 2
	}
	if kind == "observer" {
		index = 3
	}
	a := seed.identities[index]
	groups := []uint32{}
	for _, g := range a.groups[:a.count] {
		v, _ := installedPositiveID(g)
		groups = append(groups, v)
	}
	uid, _ := installedPositiveID(a.uid)
	gid, _ := installedPositiveID(a.gid)
	path := installedToolPaths[childToolIndex(kind)]
	return childEntryObservation{pid: 7002, parent: 7001, argv: [3]string{path, peer, strconv.FormatInt(d.UnixNano(), 10)}, env: [3]string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}, cwd: "/", self: path, parentExe: installedToolPaths[0], credentials: localidentity.Credentials{RealUID: uid, EffectiveUID: uid, SavedUID: uid, RealGID: gid, EffectiveGID: gid, SavedGID: gid, Groups: groups}}
}
func childCustodyTest(t *testing.T, ctx context.Context, kind, peer string) (*childCustody, *packetEndpoint, [2]*dialogueIOTest, *syntheticInstalledBackend, *childCaptureTest, bridgeBinding) {
	t.Helper()
	b, bundle, seed, target := childSourceBackendTest(t)
	v := childObservationTest(ctx, seed, kind, peer)
	capture := &childCaptureTest{value: v}
	ids, e := v.identities()
	if e != nil {
		t.Fatal(e)
	}
	a, c := make(chan packetRecordTest, 9), make(chan packetRecordTest, 9)
	x, y := make(chan struct{}), make(chan struct{})
	raw := [2]*dialogueIOTest{{in: a, out: c, closed: x, otherClosed: y, id: ids[0]}, {in: c, out: a, closed: y, otherClosed: x, id: ids[1]}}
	root, e := ownPacketEndpoint(ctx, raw[0], ids[1], func(int) error { return nil }, func(int) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = root.close(); packetRoots.Lock(); delete(packetRoots.held, root); packetRoots.Unlock() })
	p, e := newChildCustody(ctx, kind, peer, childCustodyOps{capture: capture.capture, packet: func(work context.Context) (*inheritedPacket, error) {
		return inheritedTest(t, work, &inheritedHandleTest{raw: raw[1], closed: raw[1].closed}, nil)
	}, sources: func(work context.Context) (*childSources, error) {
		return syntheticChildSourcesTest(t, work, b, bundle)
	}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		p.state.fail()
		_ = p.close()
		childCustodyRoots.Lock()
		delete(childCustodyRoots.held, p.state)
		childCustodyRoots.Unlock()
		if b := p.state.bootstrap; b != nil {
			childBootstrapRoots.Lock()
			delete(childBootstrapRoots.held, b.state)
			childBootstrapRoots.Unlock()
			if w := b.state.wire; w != nil {
				dialogueRoots.Lock()
				delete(dialogueRoots.held, w.state)
				dialogueRoots.Unlock()
			}
		}
	})
	binding := bridgeBinding{fixture: target.fixture, attempt: strings.Repeat("b", 32), peer: peer, target: target.digest}
	return p, root, raw, b, capture, binding
}
func TestChildCustodyOwnerRealWorker(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, root, _, _, capture, binding := childCustodyTest(t, ctx, "owner", "runtime")
	ids, e := capture.value.identities()
	if e != nil {
		t.Fatal(e)
	}
	w, e := newPacketDialogue(ctx, root, bridgeRoot, binding, ids, func(context.Context, string) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- w.runRoot(func(context.Context, int64) error { return nil }) }()
	o, e := p.owner(packetFactoryTest(t, "normal"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := collectPacketTest(ctx, o)
	re := <-done
	if e != nil || re != nil || string(r.Bytes) != rootProbeRole || fmt.Sprintf("%x", r.SHA256) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
		t.Fatal("real joined worker", e, re)
	}
	copyP := *p
	if copyP.close() != nil || p.close() != nil {
		t.Fatal("joined custody")
	}
	if root.counts != [2]int{7, 7} || p.state.packet.state.endpoint.counts != [2]int{7, 7} {
		t.Fatal("packet accounting reset")
	}
	childCustodyRoots.Lock()
	_, held := childCustodyRoots.held[p.state]
	childCustodyRoots.Unlock()
	if held {
		t.Fatal("successful custody held")
	}
}
func TestChildCustodyObserverBothPeers(t *testing.T) {
	for _, peer := range []string{"runtime", "migrator"} {
		t.Run(peer, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			p, root, _, _, _, binding := childCustodyTest(t, ctx, "observer", peer)
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("send")
			}
			called := 0
			if p.observe(func(work context.Context, pid int64) error {
				called++
				if !liveContext(work) || pid != 4321 {
					t.Error("observer binding")
				}
				return nil
			}) != nil || called != 1 || p.close() != nil {
				t.Fatal("observer custody")
			}
		})
	}
}
func TestChildEntryStrictLaunchVectors(t *testing.T) {
	ctx, _ := packetContextTest(t)
	_, _, seed, _ := childSourceBackendTest(t)
	for _, mode := range []string{"argv-path", "argv-peer", "leading-zero", "future", "expired", "env", "env-duplicate", "cwd", "self-path", "parent-path", "parent-init", "same-pid", "pid-over", "root", "saved-uid", "saved-gid", "taint", "groups", "group-order"} {
		t.Run(mode, func(t *testing.T) {
			v := childObservationTest(ctx, seed, "owner", "runtime")
			switch mode {
			case "argv-path":
				v.argv[0] = "/tmp/owner"
			case "argv-peer":
				v.argv[1] = "migrator"
			case "leading-zero":
				v.argv[2] = "0" + v.argv[2]
			case "future":
				v.argv[2] = strconv.FormatInt(time.Now().Add(time.Hour).UnixNano(), 10)
			case "expired":
				v.argv[2] = "1"
			case "env":
				v.env[0] = "HOME=/root"
			case "env-duplicate":
				v.env[0] = v.env[1]
			case "cwd":
				v.cwd = "/tmp"
			case "self-path":
				v.self = "/tmp/owner"
			case "parent-path":
				v.parentExe = installedToolPaths[1]
			case "parent-init":
				v.parent = 1
			case "same-pid":
				v.parent = v.pid
			case "pid-over":
				v.pid = 2147483648
			case "root":
				v.credentials.RealUID = 0
			case "saved-uid":
				v.credentials.SavedUID++
			case "saved-gid":
				v.credentials.SavedGID++
			case "taint":
				v.credentials.Tainted = true
			case "groups":
				v.credentials.Groups = append(v.credentials.Groups, 999)
			case "group-order":
				slices.Reverse(v.credentials.Groups)
			}
			if _, ok := v.entry(ctx, "owner", "runtime"); ok {
				t.Fatal("invalid fixed entry", mode)
			}
		})
	}
	v := childObservationTest(ctx, seed, "owner", "migrator")
	v.env = [3]string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	if _, ok := v.entry(ctx, "owner", "migrator"); !ok || !v.peer(seed, "owner", "migrator") {
		t.Fatal("valid unordered environment/migrator profile")
	}
}
func TestChildCustodyRetainedProfileFaultsBeforeFactory(t *testing.T) {
	for _, mode := range []string{"parent", "parent-exe", "self-exe", "credential", "saved-id", "taint", "environment", "source", "capturer-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			p, _, _, backend, capture, _ := childCustodyTest(t, ctx, "owner", "runtime")
			capture.mu.Lock()
			switch mode {
			case "parent":
				capture.value.parent++
			case "parent-exe":
				capture.value.parentExe = "/tmp/controller"
			case "self-exe":
				capture.value.self = "/tmp/owner"
			case "credential":
				capture.value.credentials.RealUID++
			case "saved-id":
				capture.value.credentials.SavedUID++
			case "taint":
				capture.value.credentials.Tainted = true
			case "environment":
				capture.value.env[0] = "HOME=/tmp"
			case "capturer-error":
				capture.err = errInstalled
			}
			capture.mu.Unlock()
			if mode == "source" {
				backend.files[3].mu.Lock()
				backend.files[3].row.inode++
				backend.files[3].mu.Unlock()
			}
			called := false
			if _, e := p.owner(func(context.Context) (*client, error) { called = true; return nil, errClient }); e == nil || called || p.close() == nil {
				t.Fatal("retained profile admitted worker")
			}
		})
	}
}
func TestChildCustodyAuthenticatedTargetFixtureAndParent(t *testing.T) {
	for _, mode := range []string{"fixture", "target", "foreign-root-pid", "non-root-parent"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			p, _, raw, _, _, binding := childCustodyTest(t, ctx, "observer", "runtime")
			d, _ := ctx.Deadline()
			if mode == "fixture" {
				binding.fixture = strings.Repeat("e", 32)
			}
			if mode == "target" {
				binding.target = strings.Repeat("e", 64)
			}
			id := raw[0].id
			if mode == "foreign-root-pid" {
				id.pid++
			}
			if mode == "non-root-parent" {
				id.uid = 101
				id.euid = 101
			}
			v := map[string]any{"kind": "admit", "seq": 0, "fixture_id": binding.fixture, "attempt_id": binding.attempt, "peer": binding.peer, "target_sha256": binding.target, "deadline_unix_ns": d.UnixNano(), "backend_pid": 4321}
			data, _ := json.Marshal(v)
			data = append(data, '\n')
			raw[1].in <- packetRecordTest{data: data, control: credentialsTest(id), flags: packetEOR}
			called := false
			if p.observe(func(context.Context, int64) error { called = true; return nil }) == nil || called || p.close() == nil {
				t.Fatal("foreign target/fixture/parent reached observer")
			}
		})
	}
}
func TestChildCustodyPendingKernelGuardRetained(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, _, _, _, capture, _ := childCustodyTest(t, ctx, "owner", "runtime")
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	capture.mu.Lock()
	capture.hook = func() { once.Do(func() { close(entered); <-release }) }
	capture.mu.Unlock()
	guarded := make(chan error, 1)
	op, cancel := context.WithCancel(ctx)
	go func() { guarded <- p.state.guard(op, "before-worker") }()
	<-entered
	cancel()
	closed := make(chan error, 1)
	copyP := *p
	go func() { closed <- copyP.close() }()
	runtime.GC()
	childCustodyRoots.Lock()
	_, held := childCustodyRoots.held[p.state]
	childCustodyRoots.Unlock()
	if !held {
		t.Fatal("pending capture lost")
	}
	select {
	case <-closed:
		t.Fatal("unreturned capture joined")
	default:
	}
	close(release)
	if <-guarded == nil || <-closed == nil {
		t.Fatal("late capture revived")
	}
}
func TestChildCustodyPendingObserverAndCloseUncertainty(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	p, root, _, _, _, binding := childCustodyTest(t, ctx, "observer", "runtime")
	if sendObserverAdmission(ctx, root, binding, 4321) != nil {
		t.Fatal("send")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- p.observe(func(context.Context, int64) error { close(entered); <-release; return nil })
	}()
	<-entered
	cancel()
	closed := make(chan error, 1)
	go func() { closed <- p.close() }()
	runtime.GC()
	select {
	case <-closed:
		t.Fatal("observer callback return fabricated")
	default:
	}
	close(release)
	if <-done == nil || <-closed == nil {
		t.Fatal("late observer revived")
	}
}
func TestChildCustodySourcesCloseFailureSuppressesSuccess(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, root, _, b, _, binding := childCustodyTest(t, ctx, "observer", "runtime")
	if sendObserverAdmission(ctx, root, binding, 4321) != nil || p.observe(func(context.Context, int64) error { return nil }) != nil {
		t.Fatal("observer setup")
	}
	b.files[3].mu.Lock()
	b.files[3].closeErr = errCleanup
	b.files[3].mu.Unlock()
	if p.close() == nil {
		t.Fatal("source close failure accepted")
	}
	childCustodyRoots.Lock()
	_, held := childCustodyRoots.held[p.state]
	childCustodyRoots.Unlock()
	if !held {
		t.Fatal("failed attempt lost")
	}
}
func TestChildCustodyEarlierGuardBoundSurvivesReturn(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, _, _, _, _, _ := childCustodyTest(t, ctx, "owner", "runtime")
	tight, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if p.state.guard(tight, "before-worker") != nil {
		t.Fatal("shortened guard")
	}
	<-tight.Done()
	called := false
	if _, e := p.owner(func(context.Context) (*client, error) { called = true; return nil, errClient }); e == nil || called || p.close() == nil {
		t.Fatal("earlier guard bound renewed")
	}
}
func TestChildCustodyInvalidInputsBeforeProviders(t *testing.T) {
	var calls atomic.Int32
	ops := childCustodyOps{capture: func(context.Context) (childEntryObservation, error) {
		calls.Add(1)
		return childEntryObservation{}, errInstalled
	}, packet: func(context.Context) (*inheritedPacket, error) { calls.Add(1); return nil, errClient }, sources: func(context.Context) (*childSources, error) { calls.Add(1); return nil, errInstalled }}
	for _, kind := range []string{"controller", "owner"} {
		p, e := newChildCustody(context.Background(), kind, "runtime", ops)
		if p != nil || e == nil {
			t.Fatal("invalid entry")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid context acquired resources")
	}
}

func TestChildEntryStableCaptureNoRetryOrAlias(t *testing.T) {
	for _, mode := range []string{"valid", "parent", "path", "credentials", "buffer-reuse", "first-error", "second-error", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			_, _, seed, _ := childSourceBackendTest(t)
			v := childObservationTest(ctx, seed, "owner", "runtime")
			calls := 0
			got, e := captureChildStable(ctx, func(context.Context) (childEntryObservation, error) {
				calls++
				if mode == "first-error" || mode == "second-error" && calls == 2 {
					return childEntryObservation{}, errInstalled
				}
				if calls == 2 {
					switch mode {
					case "parent":
						v.parent++
					case "path":
						v.parentExe = "/tmp/controller"
					case "credentials":
						v.credentials.SavedUID++
					case "buffer-reuse":
						v.credentials.Groups[0]++
					case "cancel":
						cancel()
					}
				}
				return v, nil
			})
			if mode == "valid" {
				if e != nil || calls != 2 {
					t.Fatal("stable")
				}
				v.credentials.Groups[0]++
				if got.credentials.Groups[0] == v.credentials.Groups[0] {
					t.Fatal("capture retained provider buffer")
				}
				return
			}
			if e == nil || calls > 2 {
				t.Fatal("unstable capture retried or accepted")
			}
		})
	}
}
func TestChildCustodyInitialRefusalBeforeDescriptorAdoption(t *testing.T) {
	for _, mode := range []string{"root", "saved-id", "wrong-path", "wrong-parent", "extra-env", "late", "capture-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			_, _, seed, _ := childSourceBackendTest(t)
			v := childObservationTest(ctx, seed, "owner", "runtime")
			switch mode {
			case "root":
				v.credentials.RealUID = 0
			case "saved-id":
				v.credentials.SavedGID++
			case "wrong-path":
				v.argv[0] = "/tmp/owner"
			case "wrong-parent":
				v.parentExe = "/tmp/controller"
			case "extra-env":
				v.env[0] = "HOME=/root"
			case "late":
				v.argv[2] = "1"
			}
			calls := 0
			p, e := newChildCustody(ctx, "owner", "runtime", childCustodyOps{capture: func(context.Context) (childEntryObservation, error) {
				if mode == "capture-error" {
					return v, errInstalled
				}
				return v, nil
			}, packet: func(context.Context) (*inheritedPacket, error) { calls++; return nil, errClient }, sources: func(context.Context) (*childSources, error) { calls++; return nil, errInstalled }})
			if e == nil || p == nil || calls != 0 || p.close() == nil {
				t.Fatal("invalid entry touched descriptors")
			}
			childCustodyRoots.Lock()
			delete(childCustodyRoots.held, p.state)
			childCustodyRoots.Unlock()
		})
	}
}
func TestChildCustodyPendingSourceGuardRetainsCallerCancellation(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, _, _, b, _, _ := childCustodyTest(t, ctx, "owner", "runtime")
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	b.files[3].readHook = func() { once.Do(func() { close(entered); <-release }) }
	op, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- p.state.guard(op, "before-worker") }()
	<-entered
	cancel()
	closed := make(chan error, 1)
	go func() { closed <- p.close() }()
	runtime.GC()
	select {
	case <-closed:
		t.Fatal("pending source guard joined by cancellation")
	default:
	}
	close(release)
	if <-done == nil || <-closed == nil {
		t.Fatal("late source guard revived")
	}
}
func TestChildCustodyPendingFactoryRetainsActualReturn(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	p, root, _, _, _, binding := childCustodyTest(t, ctx, "owner", "runtime")
	d, _ := ctx.Deadline()
	data, _ := json.Marshal(map[string]any{"kind": "admit", "seq": 0, "fixture_id": binding.fixture, "attempt_id": binding.attempt, "peer": binding.peer, "target_sha256": binding.target, "deadline_unix_ns": d.UnixNano()})
	data = append(data, '\n')
	if root.send(ctx, data) != nil {
		t.Fatal("send")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, e := p.owner(func(context.Context) (*client, error) { close(entered); <-release; return nil, errClient })
		done <- e
	}()
	<-entered
	cancel()
	closed := make(chan error, 1)
	go func() { closed <- p.close() }()
	runtime.GC()
	select {
	case <-closed:
		t.Fatal("factory actual return fabricated")
	default:
	}
	close(release)
	if <-done == nil || <-closed == nil {
		t.Fatal("late factory revived")
	}
}

func TestChildCustodyLateFinalSourceCloseCannotRenewAdmission(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, root, _, b, _, binding := childCustodyTest(t, ctx, "observer", "runtime")
	tight, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if sendObserverAdmission(tight, root, binding, 4321) != nil || p.observe(func(context.Context, int64) error { return nil }) != nil {
		t.Fatal("shortened observer setup")
	}
	b.files[3].mu.Lock()
	b.files[3].closeHook = func() { <-tight.Done() }
	b.files[3].mu.Unlock()
	if p.close() == nil {
		t.Fatal("late final source join renewed admitted wall")
	}
	for _, f := range b.files {
		f.mu.Lock()
		closes := f.closes
		f.mu.Unlock()
		if closes != 1 {
			t.Fatal("cleanup skipped or retried source", closes)
		}
	}
}
func TestChildCustodyPendingInitialCaptureRetainsBeforeAcquisition(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var acquired atomic.Int32
	done := make(chan *childCustody, 1)
	go func() {
		p, _ := newChildCustody(ctx, "owner", "runtime", childCustodyOps{capture: func(context.Context) (childEntryObservation, error) {
			close(entered)
			<-release
			return childEntryObservation{}, nil
		}, packet: func(context.Context) (*inheritedPacket, error) { acquired.Add(1); return nil, errClient }, sources: func(context.Context) (*childSources, error) { acquired.Add(1); return nil, errInstalled }})
		done <- p
	}()
	<-entered
	cancel()
	runtime.GC()
	childCustodyRoots.Lock()
	held := len(childCustodyRoots.held)
	childCustodyRoots.Unlock()
	if held != 1 {
		t.Fatal("initial callback was not rooted")
	}
	close(release)
	p := <-done
	if p == nil || p.close() == nil || acquired.Load() != 0 {
		t.Fatal("late initial capture revived acquisition")
	}
	childCustodyRoots.Lock()
	delete(childCustodyRoots.held, p.state)
	childCustodyRoots.Unlock()
}
func TestChildCustodyRedactsSnapshotsAndHandles(t *testing.T) {
	ctx, _ := packetContextTest(t)
	p, _, _, _, capture, _ := childCustodyTest(t, ctx, "owner", "runtime")
	for _, text := range []string{fmt.Sprintf("%v %#v", p, p), fmt.Sprintf("%v %#v", p.state.sources, p.state.sources), fmt.Sprintf("%v %#v", capture.value, capture.value)} {
		for _, canary := range []string{"7001", "7002", "/usr/local/", "PATH=", "target_sha256"} {
			if strings.Contains(text, canary) {
				t.Fatal("private comparison leaked")
			}
		}
	}
	_ = p.close()
}
