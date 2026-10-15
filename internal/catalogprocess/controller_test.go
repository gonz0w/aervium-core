// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Separate host helper, not an installed entry. FD3 is a FIFO gate; the packet
// participant runs independently in the PARENT with synthetic credential bytes.
// No parent-side goroutine impersonation is claimed as native child protocol.
func TestControllerHelperProbe(t *testing.T) {
	sep := -1
	for i, a := range os.Args {
		if a == "--controller-probe" {
			sep = i
			break
		}
	}
	if sep < 0 {
		return
	}
	kind := os.Args[sep+1]
	if !slices.Equal(os.Environ(), []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}) {
		os.Exit(81)
	}
	if d, e := os.Getwd(); e != nil || d != "/" {
		os.Exit(82)
	}
	f := os.NewFile(3, "host FIFO gate")
	if f == nil {
		os.Exit(83)
	}
	syscall.CloseOnExec(3)
	var b [2]byte
	n, e := f.Read(b[:])
	if e != nil || n != 1 || b[0] != 'g' {
		os.Exit(84)
	}
	if kind == "owner" {
		_, _ = io.WriteString(os.Stdout, rootProbeRole)
	} else if kind == "bad-owner" {
		_, _ = io.WriteString(os.Stdout, "private-canary")
	} else {
		_, _ = io.WriteString(os.Stdout, "{\"backend_pid\":1234,\"kind\":\"ready\"}\n{\"backend_present\":false,\"kind\":\"absent\"}\n{\"kind\":\"closed\"}\n")
	}
	os.Exit(0)
}

type controllerRouteTest struct {
	t           *testing.T
	ctx         context.Context
	kind, peer  string
	sources     *installedSources
	read, write *os.File
	root, other *packetEndpoint
	raw         [2]*dialogueIOTest
	done        chan struct{}
	once        sync.Once
	err         error
	child       *client
	childWire   *packetDialogue
	mode        string
}

func (r *controllerRouteTest) childFile() *os.File { return r.read }
func (r *controllerRouteTest) handed() error       { return r.read.Close() }
func controllerRootIdentityTest() bridgeIdentity {
	return bridgeIdentity{pid: uint32(os.Getpid()), groups: []uint32{0}}
}
func (r *controllerRouteTest) bind(ctx context.Context, p *os.Process) (*packetEndpoint, error) {
	rootID := controllerRootIdentityTest()
	index := 1
	if r.peer == "migrator" {
		index = 2
	}
	if r.kind == "observer" {
		index = 3
	}
	a := r.sources.state.seed.identities[index]
	peerID := bridgeIdentity{pid: uint32(p.Pid), uid: uint32(a.uid), euid: uint32(a.uid), gid: uint32(a.gid), egid: uint32(a.gid)}
	for _, g := range a.groups[:a.count] {
		peerID.groups = append(peerID.groups, uint32(g))
	}
	x, y := make(chan packetRecordTest, 9), make(chan packetRecordTest, 9)
	c, d := make(chan struct{}), make(chan struct{})
	r.raw = [2]*dialogueIOTest{{in: x, out: y, closed: c, otherClosed: d, id: rootID}, {in: y, out: x, closed: d, otherClosed: c, id: peerID}}
	var e error
	r.root, e = ownPacketEndpoint(ctx, r.raw[0], peerID, func(int) error { return nil }, func(int) error { return nil })
	if e != nil {
		return r.root, e
	}
	r.other, e = ownPacketEndpoint(ctx, r.raw[1], rootID, func(int) error { return nil }, func(int) error { return nil })
	if e != nil {
		return r.root, e
	}
	r.raw[0].mutate = func(data []byte) []byte {
		var v map[string]any
		_ = json.Unmarshal(data, &v)
		if v["kind"] == "admit" {
			binding := bridgeBinding{fixture: v["fixture_id"].(string), attempt: v["attempt_id"].(string), peer: r.peer, target: v["target_sha256"].(string)}
			go func() {
				defer close(r.done)
				defer r.write.Close()
				if r.kind == "observer" {
					work, cancel, _, e := receiveObserverAdmission(r.ctx, r.other, binding)
					if e != nil {
						_ = r.other.close()
						return
					}
					cancel()
					if !liveContext(r.ctx) {
						_ = r.other.close()
						return
					}
					_ = work
					if r.other.close() != nil {
						return
					}
				} else {
					w, e := newPacketDialogue(r.ctx, r.other, bridgeOwner, binding, [2]bridgeIdentity{rootID, peerID}, func(context.Context, string) error { return nil })
					r.childWire = w
					if e != nil {
						return
					}
					mode := "normal"
					if r.mode == "second-worker" && r.peer == "migrator" {
						mode = "stderr"
					}
					o, e := startPacketOwner(w, func(work context.Context) (*client, error) {
						cl, e := controllerFramedClientTest(work, factoryTest(r.t, mode, "aervium_"+r.peer))
						r.child = cl
						return cl, e
					})
					if e == nil {
						_, e = collectPacketControllerTest(r.ctx, o, "aervium_"+r.peer)
					} else if o != nil {
						_ = o.Finish(r.ctx, 0, false)
					}
					if e != nil {
						return
					}
				}
				_, _ = r.write.Write([]byte{'g'})
			}()
		}
		return data
	}
	return r.root, nil
}
func (r *controllerRouteTest) close() error {
	r.once.Do(func() {
		if r.root != nil && r.root.close() != nil {
			r.err = errCleanup
		}
		if r.other != nil && r.other.close() != nil {
			r.err = errCleanup
		}
		// If bind never supplied an admit, the counterpart never started.
		if r.root != nil {
			r.raw[0].mu.Lock()
			started := len(r.raw[0].sent) > 0
			r.raw[0].mu.Unlock()
			if started {
				<-r.done
			}
		}
		if r.read != nil {
			_ = r.read.Close()
		}
		if r.write != nil {
			_ = r.write.Close()
		}
	})
	return r.err
}
func collectPacketControllerTest(ctx context.Context, o *packetOwner, peer string) ([]byte, error) {
	session, e := catalogworker.New(ctx, o)
	if e != nil {
		if session != nil {
			_ = session.Close()
		} else {
			_ = o.Finish(ctx, 0, false)
		}
		return nil, e
	}
	r, e := catalogroles.Collect(ctx, peer, session)
	return r.Bytes, e
}
func controllerSourcesTest(t *testing.T, ctx context.Context, b *syntheticInstalledBackend, bundle installedBundle, seed installedSeed) (*installedSources, error) {
	t.Helper()
	s, e := registerInstalledSources(ctx, b.ops())
	if e != nil {
		return s, e
	}
	s.state.bundle = bundle
	s.state.seed = seed
	for i, path := range []string{"/usr/local/share/aervium-schema-role/launch-v1.json", "/usr/local/share/aervium-schema-role/seed-v1.json"} {
		pin := bundle.digest
		if i == 1 {
			pin = seed.digest
		}
		if _, e = s.state.open(installedSourcePolicy{row: installedFile{path: path, kind: "content", mode: 0444, links: 1, sha: pin}, cap: 16384}); e != nil {
			return s, e
		}
	}
	for _, tool := range bundle.tools {
		if _, e = s.state.open(installedSourcePolicy{row: installedFile{path: tool.path, kind: "content", mode: 0555, bytes: tool.bytes, links: 1, sha: tool.sha}, cap: 33554432}); e != nil {
			return s, e
		}
	}
	for i, row := range seed.files {
		cap := int64(1048576)
		if i < 3 {
			cap = 65536
		}
		if i == 3 {
			cap = 0
		}
		if i >= 7 {
			cap = 8388608
		}
		if _, e = s.state.open(installedSourcePolicy{row: row, cap: cap, pinnedStat: true}); e != nil {
			return s, e
		}
	}
	return s, s.guard()
}

type controllerFixtureTest struct {
	helperHooks func(string, string, *rootProcessOps)
	t           *testing.T
	ops         controllerOps
	backend     *syntheticInstalledBackend
	routes      []*controllerRouteTest
	events      []string
	server      *rootProcess
	closeCalls  int
	mode        string
}

func controllerFixture(t *testing.T, mode string) *controllerFixtureTest {
	t.Helper()
	b, bundle, seed, targetWire, target := installedSourceFixture(t)
	f := &controllerFixtureTest{t: t, backend: b, mode: mode}
	f.ops = controllerOps{synthetic: true, root: controllerRootIdentityTest, absence: func(pid int64) syscall.Errno {
		if pid != 1234 {
			t.Error("observer PID")
		}
		if mode == "absence" {
			return syscall.EPERM
		}
		return syscall.ESRCH
	}}
	if mode == "root-profile" {
		f.ops.root = func() bridgeIdentity { id := controllerRootIdentityTest(); id.groups = []uint32{0, 1}; return id }
	}
	f.ops.sources = func(ctx context.Context) (*installedSources, error) {
		f.events = append(f.events, "sources")
		return controllerSourcesTest(t, ctx, b, bundle, seed)
	}
	f.ops.server = func(ctx context.Context, s *installedSources) (*rootProcess, error) {
		f.events = append(f.events, "server")
		h := rootHostOps(t, "server", "server")
		h.ops.guard = func(context.Context) error { return s.guard() }
		if mode == "server-start" {
			h.ops.h.start = func(*exec.Cmd) error { return io.ErrClosedPipe }
		}
		if mode == "server-stop" {
			old := h.ops.stop
			h.ops.stop = func(p *os.Process) error { _ = old(p); return io.ErrClosedPipe }
		}
		p, e := newRootProcess(ctx, "server", "", h.ops)
		f.server = p
		return p, e
	}
	f.ops.target = func(ctx context.Context, s *installedSources, p *rootProcess, id string) ([]byte, installedTarget, error) {
		f.events = append(f.events, "target")
		m := installedTestMap(t, targetWire)
		m["fixture_id"] = id
		p.state.mu.Lock()
		pid := p.state.process.Pid
		p.state.mu.Unlock()
		installedPath(m, "server")["pid"] = pid
		target.fixture = id
		target.server.pid = int64(pid)
		if mode == "target-pid" {
			target.server.pid++
		}
		wire := installedTestWire(t, m)
		target.digest = installedHash(wire)
		if mode == "" {
			if _, e := parseInstalledTarget(wire, target, bundle, seed); e != nil {
				t.Error("test target invalid")
			}
		}
		return wire, target, nil
	}
	f.ops.targetGuard = func(_ context.Context, stage string) error {
		if mode == "guard-second" && stage == "before-owner" && len(f.routes) == 2 {
			return errClient
		}
		return nil
	}
	f.ops.targetClose = func() error {
		f.closeCalls++
		f.events = append(f.events, "target-close")
		if f.server != nil {
			f.server.state.mu.Lock()
			joined := f.server.state.waitReturned
			for _, done := range []chan struct{}{f.server.state.outDone, f.server.state.errDone} {
				select {
				case <-done:
				default:
					joined = false
				}
			}
			f.server.state.mu.Unlock()
			if mode != "server-start" && !joined {
				t.Error("target close before server joins")
			}
		}
		if mode == "target-close" {
			return io.ErrClosedPipe
		}
		return nil
	}
	f.ops.helper = func(ctx context.Context, s *installedSources, kind, peer string) (*rootProcess, error) {
		f.events = append(f.events, kind+":"+peer)
		self, e := os.Executable()
		if e != nil {
			return nil, e
		}
		r, w, e := os.Pipe()
		if e != nil {
			return nil, e
		}
		route := &controllerRouteTest{t: t, ctx: ctx, kind: kind, peer: peer, sources: s, read: r, write: w, done: make(chan struct{}), mode: mode}
		f.routes = append(f.routes, route)
		outputKind := kind
		if mode == "second-candidate" && kind == "owner" && peer == "migrator" {
			outputKind = "bad-owner"
		}
		ops := rootProcessOps{guard: func(context.Context) error { return s.guard() }, route: func(context.Context) (rootLaunchRoute, error) { return route, nil }, validate: func(c *exec.Cmd, r rootLaunchRoute) bool {
			return c.Path == self && c.Dir == "/" && c.SysProcAttr == nil && slices.Equal(c.Env, []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}) && len(c.ExtraFiles) == 1 && c.ExtraFiles[0] == r.childFile()
		}}
		ops.h = defaults(func() (*exec.Cmd, error) {
			c := exec.Command(self, "-test.run=^TestControllerHelperProbe$", "--", "--controller-probe", outputKind)
			c.Dir = "/"
			c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
			c.ExtraFiles = []*os.File{r}
			return c, nil
		})
		if mode == "observer-start" && kind == "observer" {
			ops.h.start = func(*exec.Cmd) error { return io.ErrClosedPipe }
		}
		if f.helperHooks != nil {
			f.helperHooks(kind, peer, &ops)
		}
		return newRootProcess(ctx, kind, peer, ops)
	}
	return f
}
func newControllerTest(t *testing.T, f *controllerFixtureTest) (*fixtureController, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	p, e := newHostController(ctx, f.ops)
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	t.Cleanup(func() {
		cancel()
		_, _ = p.finish()
		for _, r := range f.routes {
			_ = r.close()
			if r.child != nil {
				clearTest(t, r.child)
			}
			if r.childWire != nil {
				_ = r.childWire.finish()
				dialogueRoots.Lock()
				delete(dialogueRoots.held, r.childWire.state)
				dialogueRoots.Unlock()
			}
			for _, endpoint := range []*packetEndpoint{r.root, r.other} {
				if endpoint != nil {
					_ = endpoint.close()
					packetRoots.Lock()
					delete(packetRoots.held, endpoint)
					packetRoots.Unlock()
				}
			}
		}
		for _, w := range p.state.wires {
			dialogueRoots.Lock()
			delete(dialogueRoots.held, w.state)
			dialogueRoots.Unlock()
		}
		resetRootProcessTests(t)
		if p.state.sources != nil {
			_ = p.state.sources.close()
		}
		resetInstalledTestRoots(t)
		controllerRoots.Lock()
		delete(controllerRoots.held, p.state)
		controllerRoots.Unlock()
	})
	return p, cancel
}
func TestControllerBothPeersAndFinalLocalJoins(t *testing.T) {
	f := controllerFixture(t, "")
	p, cancel := newControllerTest(t, f)
	defer cancel()
	r, e := p.run()
	if e != nil {
		t.Fatalf("controller %v events=%v openings=%d sealed=%v next=%d", e, f.events, p.state.openings, p.state.sources.state.sealed, p.state.next)
	}
	for _, v := range r {
		if string(v.Bytes) != rootProbeRole {
			t.Fatal("independent role golden")
		}
	}
	if p.state.openings != 4 || p.state.next != 2 || p.state.active || f.closeCalls != 1 {
		t.Fatal("slot or teardown count")
	}
	want := []string{"sources", "server", "target", "owner:runtime", "observer:runtime", "owner:migrator", "observer:migrator", "target-close"}
	if !slices.Equal(f.events, want) {
		t.Fatal("ordering", f.events)
	}
	if rootCount() != 0 || installedRootsCount() != 0 {
		t.Fatal("local roots released before/after joins incorrectly")
	}
	copy := *p
	r[0].Bytes[0] = 'x'
	again, e := copy.finish()
	if e != nil || string(again[0].Bytes) != rootProbeRole || f.closeCalls != 1 {
		t.Fatal("copy/result ownership")
	}
}
func TestControllerFaultsSuppressBothCandidates(t *testing.T) {
	for _, mode := range []string{"server-start", "target-pid", "observer-start", "absence", "second-worker", "second-candidate", "guard-second", "target-close", "server-stop", "root-profile"} {
		t.Run(mode, func(t *testing.T) {
			f := controllerFixture(t, mode)
			p, cancel := newControllerTest(t, f)
			defer cancel()
			r, e := p.run()
			if e == nil || len(r[0].Bytes) != 0 || len(r[1].Bytes) != 0 {
				t.Fatal("failed fixture published candidates")
			}
			select {
			case <-p.state.terminal:
			default:
				t.Fatal("missing terminal failure")
			}
			if mode == "second-worker" || mode == "second-candidate" || mode == "target-close" {
				if p.state.openings < 3 {
					t.Fatal("failed reservation not consumed")
				}
			}
			before := p.state.openings
			if _, e = p.run(); e == nil || p.state.openings != before {
				t.Fatal("failed reservation retried")
			}
			controllerRoots.Lock()
			_, held := controllerRoots.held[p.state]
			controllerRoots.Unlock()
			if !held {
				t.Fatal("failed custody lost")
			}
		})
	}
}
func TestControllerPendingAcquisitionRetainsCustody(t *testing.T) {
	f := controllerFixture(t, "")
	original := f.ops.sources
	entered, release := make(chan struct{}), make(chan struct{})
	f.ops.sources = func(ctx context.Context) (*installedSources, error) { close(entered); <-release; return original(ctx) }
	p, cancel := newControllerTest(t, f)
	done := make(chan error, 1)
	go func() { _, e := p.run(); done <- e }()
	awaitControllerCallbackTest(t, p, entered, release, done)
	cancel()
	runtime.GC()
	select {
	case <-p.state.terminal:
	case <-time.After(time.Second):
		t.Fatal("terminal wait blocked on source factory")
	}
	joined := make(chan error, 1)
	go func() { _, e := p.finish(); joined <- e }()
	select {
	case <-joined:
		t.Fatal("factory assumed joined")
	default:
	}
	close(release)
	if <-done == nil || <-joined == nil {
		t.Fatal("late acquisition revived")
	}
}
func TestControllerPendingTargetCloseAndCopiedFinish(t *testing.T) {
	f := controllerFixture(t, "")
	original := f.ops.targetClose
	entered, release := make(chan struct{}), make(chan struct{})
	f.ops.targetClose = func() error { close(entered); <-release; return original() }
	p, cancel := newControllerTest(t, f)
	done := make(chan error, 1)
	go func() { _, e := p.run(); done <- e }()
	awaitControllerCallbackTest(t, p, entered, release, done)
	cancel()
	runtime.GC()
	copy := *p
	joined := make(chan error, 1)
	go func() { _, e := copy.finish(); joined <- e }()
	select {
	case <-joined:
		t.Fatal("namespace callback assumed joined")
	default:
	}
	close(release)
	runErr, joinErr := <-done, <-joined
	if runErr == nil || joinErr == nil || f.closeCalls != 1 {
		t.Fatal("late close revived or repeated")
	}
}
func TestControllerInvalidEntryAndNoImplicitStart(t *testing.T) {
	f := controllerFixture(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 31*time.Second)
	defer cancel()
	if p, e := newHostController(ctx, f.ops); e == nil || p != nil {
		t.Fatal("renewed controller")
	}
	f.ops.synthetic = false
	short, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if p, e := newHostController(short, f.ops); e == nil || p != nil {
		t.Fatal("native authority inferred")
	}
	f.ops.synthetic = true
	p, c := newControllerTest(t, f)
	defer c()
	if _, e := p.finish(); e == nil || len(f.events) != 0 {
		t.Fatal("finish acquired resources")
	}
}

func TestControllerNoNextPeerBeforeHelperWait(t *testing.T) {
	f := controllerFixture(t, "")
	entered, release := make(chan struct{}), make(chan struct{})
	f.helperHooks = func(kind, peer string, ops *rootProcessOps) {
		if kind == "owner" && peer == "runtime" {
			old := ops.h.wait
			ops.h.wait = func(c *exec.Cmd) (bool, error) { ok, e := old(c); close(entered); <-release; return ok, e }
		}
	}
	p, cancel := newControllerTest(t, f)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := p.run(); done <- e }()
	awaitControllerCallbackTest(t, p, entered, release, done)
	p.state.mu.Lock()
	openings, next := p.state.openings, p.state.next
	p.state.mu.Unlock()
	if openings != 2 || next != 0 {
		t.Fatal("next peer before helper Wait", openings, next)
	}
	select {
	case <-done:
		t.Fatal("helper Wait fabricated")
	default:
	}
	close(release)
	if <-done != nil {
		t.Fatal("released helper join")
	}
}
func TestControllerPendingServerStopRetainsWaitAndNamespace(t *testing.T) {
	f := controllerFixture(t, "")
	old := f.ops.server
	entered, release := make(chan struct{}), make(chan struct{})
	f.ops.server = func(ctx context.Context, s *installedSources) (*rootProcess, error) {
		p, e := old(ctx, s)
		if p != nil {
			stop := p.state.ops.stop
			p.state.ops.stop = func(process *os.Process) error { e := stop(process); close(entered); <-release; return e }
		}
		return p, e
	}
	p, cancel := newControllerTest(t, f)
	done := make(chan error, 1)
	go func() { _, e := p.run(); done <- e }()
	awaitControllerCallbackTest(t, p, entered, release, done)
	cancel()
	runtime.GC()
	if f.closeCalls != 0 {
		t.Fatal("namespace release before stop callback")
	}
	controllerRoots.Lock()
	_, held := controllerRoots.held[p.state]
	controllerRoots.Unlock()
	if !held {
		t.Fatal("pending stop lost")
	}
	select {
	case <-done:
		t.Fatal("stop callback assumed joined")
	default:
	}
	close(release)
	if <-done == nil {
		t.Fatal("late stop revived")
	}
}
func TestControllerEarlyObserverDoesNotConsumeExtraOpening(t *testing.T) {
	f := controllerFixture(t, "")
	p, cancel := newControllerTest(t, f)
	defer cancel()
	if p.observe(p.state.ctx, "runtime", bridgeBinding{}, 4321, nil) == nil || p.state.openings != 0 {
		t.Fatal("observer admitted without joined/EOF")
	}
	if _, e := p.finish(); e == nil {
		t.Fatal("early observer recovered")
	}
}
func TestControllerPendingHelperFactoryRetainsOwnedProcess(t *testing.T) {
	f := controllerFixture(t, "")
	old := f.ops.helper
	entered, release := make(chan struct{}), make(chan struct{})
	f.ops.helper = func(ctx context.Context, s *installedSources, kind, peer string) (*rootProcess, error) {
		p, e := old(ctx, s, kind, peer)
		if kind == "owner" {
			close(entered)
			<-release
		}
		return p, e
	}
	p, cancel := newControllerTest(t, f)
	done := make(chan error, 1)
	go func() { _, e := p.run(); done <- e }()
	awaitControllerCallbackTest(t, p, entered, release, done)
	cancel()
	runtime.GC()
	select {
	case <-p.state.terminal:
	case <-time.After(time.Second):
		t.Fatal("terminal blocked on helper factory")
	}
	controllerRoots.Lock()
	_, held := controllerRoots.held[p.state]
	controllerRoots.Unlock()
	if !held {
		t.Fatal("pending helper lost")
	}
	close(release)
	if <-done == nil {
		t.Fatal("late helper acquired success")
	}
}
