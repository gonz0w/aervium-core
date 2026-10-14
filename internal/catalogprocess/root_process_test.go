// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const rootProbeRole = `{"memberships":[],"profile":"pg18.6-initial-four-role-v1","role_slice_contract":1,"roles":[{"bypass_rls":false,"configuration":null,"connection_limit":-1,"create_database":false,"create_role":false,"inherit":false,"login":false,"name":"aervium_bookkeeping_executor","replication":false,"superuser":false,"valid_until":null},{"bypass_rls":false,"configuration":null,"connection_limit":-1,"create_database":false,"create_role":false,"inherit":false,"login":true,"name":"aervium_migrator","replication":false,"superuser":false,"valid_until":null},{"bypass_rls":false,"configuration":null,"connection_limit":-1,"create_database":false,"create_role":false,"inherit":false,"login":true,"name":"aervium_runtime","replication":false,"superuser":false,"valid_until":null},{"bypass_rls":false,"configuration":null,"connection_limit":-1,"create_database":false,"create_role":false,"inherit":false,"login":false,"name":"aervium_storage_owner","replication":false,"superuser":false,"valid_until":null}],"settings":[]}
`

// Only a private host test child uses these flags. It exercises real exec/pipe/
// Wait/FD transfer; no synthetic PID/group/source/route supplies native authority.
func TestRootProcessProbe(t *testing.T) {
	args := os.Args
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		return
	}
	mode := args[sep+1]
	if !slices.Equal(os.Environ(), []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}) {
		os.Exit(90)
	}
	cwd, e := os.Getwd()
	if e != nil || cwd != "/" {
		os.Exit(91)
	}
	if !strings.HasPrefix(mode, "server") {
		f := os.NewFile(3, "synthetic-fd3")
		if f == nil {
			os.Exit(92)
		}
		st, e := f.Stat()
		if e != nil || st.Mode()&os.ModeNamedPipe == 0 {
			os.Exit(93)
		}
		syscall.CloseOnExec(3) // classify this synthetic bridge before any test exec
	}
	switch mode {
	case "owner":
		_, _ = io.WriteString(os.Stdout, rootProbeRole)
	case "observer":
		_, _ = io.WriteString(os.Stdout, "{\"backend_pid\":1234,\"kind\":\"ready\"}\n{\"backend_present\":false,\"kind\":\"absent\"}\n{\"kind\":\"closed\"}\n")
	case "bad-role":
		_, _ = io.WriteString(os.Stdout, strings.Replace(rootProbeRole, "\"superuser\":false", "\"superuser\":true", 1))
	case "overflow":
		_, _ = io.WriteString(os.Stdout, rootProbeRole+"x")
	case "stderr":
		_, _ = io.WriteString(os.Stdout, rootProbeRole)
		_, _ = io.WriteString(os.Stderr, "private-error-canary")
	case "exit":
		_, _ = io.WriteString(os.Stdout, rootProbeRole)
		os.Exit(7)
	case "hold":
		time.Sleep(2 * time.Second)
	case "server-inherit":
		time.Sleep(2 * time.Second)
	case "server", "server-overflow":
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt)
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'o'}, 32768))
		n := 98304
		if mode == "server-overflow" {
			n++
		}
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'e'}, n))
		<-stop
	case "server-early":
		_, _ = os.Stdout.Write([]byte("private-server-canary"))
	default:
		os.Exit(94)
	}
	os.Exit(0)
}

type hostRootRoute struct {
	mu                               sync.Mutex
	read, write                      *os.File
	handCalls, bindCalls, closeCalls int
	handErr, bindErr, closeErr       error
	bindHook, closeHook              func()
	boundPID                         int
}

func (r *hostRootRoute) childFile() *os.File { return r.read }
func (r *hostRootRoute) handed() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handCalls++
	e := r.read.Close()
	if e != nil {
		return errCleanup
	}
	return r.handErr
}
func (r *hostRootRoute) bind(_ context.Context, p *os.Process) (*packetEndpoint, error) {
	r.mu.Lock()
	r.bindCalls++
	r.boundPID = p.Pid
	hook, e := r.bindHook, r.bindErr
	r.mu.Unlock()
	if hook != nil {
		hook()
	}
	return nil, e
}
func (r *hostRootRoute) close() error {
	r.mu.Lock()
	r.closeCalls++
	hook, e := r.closeHook, r.closeErr
	handed := r.handCalls != 0
	r.mu.Unlock()
	if hook != nil {
		hook()
	}
	if !handed {
		_ = r.read.Close()
	}
	_ = r.write.Close()
	return e
}

type rootHostFixture struct {
	cmd   *exec.Cmd
	route *hostRootRoute
	ops   rootProcessOps
}

func TestPacketOriginalCloseDoesNotRetryUncertainDescriptor(t *testing.T) {
	for _, bad := range []bool{false, true} {
		calls := 0
		record := &packetOriginalClose{}
		closeFn := func() error {
			calls++
			if bad {
				return errors.New("private-close-canary")
			}
			return nil
		}
		first := record.run(closeFn)
		bad = false
		second := record.run(closeFn)
		if calls != 1 || first != second {
			t.Fatal("original close was retried/revived")
		}
		if first != nil && first != errCleanup {
			t.Fatal("raw close error exposed")
		}
	}
}

func TestRootProcessDelayedWaitAndPipeClose(t *testing.T) {
	for _, stage := range []string{"wait", "close"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := rootTestCtx(t, 3*time.Second)
			defer cancel()
			f := rootHostOps(t, "owner", "owner")
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			if stage == "wait" {
				actual := f.ops.h.wait
				f.ops.h.wait = func(c *exec.Cmd) (bool, error) {
					ok, e := actual(c)
					once.Do(func() { close(entered) })
					<-release
					return ok, e
				}
			} else {
				actual := f.ops.h.close
				f.ops.h.close = func(file *os.File) error { e := actual(file); once.Do(func() { close(entered); <-release }); return e }
			}
			p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
			if e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- p.join() }()
			<-entered
			runtime.GC()
			if rootCount() != 1 {
				t.Fatal("pending Wait/close callback discarded")
			}
			select {
			case <-done:
				t.Fatal("pending Wait/close joined early")
			default:
			}
			close(release)
			if <-done != nil {
				t.Fatal("confirmed callback join failed")
			}
			if rootCount() != 0 {
				t.Fatal("confirmed callbacks not released")
			}
		})
	}
}

func rootHostOps(t *testing.T, mode, kind string) *rootHostFixture {
	t.Helper()
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	f := &rootHostFixture{}
	f.ops = rootProcessOps{guard: func(context.Context) error { return nil }, validate: func(c *exec.Cmd, r rootLaunchRoute) bool {
		return c.Path == self && c.Dir == "/" && slices.Equal(c.Env, []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}) && c.SysProcAttr == nil && (kind == "server" && len(c.ExtraFiles) == 0 || kind != "server" && len(c.ExtraFiles) == 1 && c.ExtraFiles[0] == r.childFile())
	}, stop: func(p *os.Process) error { return p.Signal(os.Interrupt) }}
	if kind != "server" {
		f.ops.route = func(context.Context) (rootLaunchRoute, error) {
			r, w, e := os.Pipe()
			route := &hostRootRoute{read: r, write: w}
			f.route = route
			return route, e
		}
	}
	f.ops.h = defaults(func() (*exec.Cmd, error) {
		c := exec.Command(self, "-test.run=^TestRootProcessProbe$", "--", mode)
		c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
		c.Dir = "/"
		if f.route != nil {
			c.ExtraFiles = []*os.File{f.route.read}
		}
		f.cmd = c
		return c, nil
	})
	f.ops.h.start = func(c *exec.Cmd) error { return c.Start() }
	return f
}
func rootCount() int {
	rootProcessRoots.Lock()
	defer rootProcessRoots.Unlock()
	return len(rootProcessRoots.held)
}
func resetRootProcessTests(t *testing.T) {
	t.Helper()
	rootProcessRoots.Lock()
	defer rootProcessRoots.Unlock()
	for s := range rootProcessRoots.held {
		for _, done := range []chan struct{}{s.startDone, s.waitDone, s.outDone, s.errDone, s.wallDone} {
			select {
			case <-done:
			default:
				t.Fatal("test reset before operation joined")
			}
		}
		delete(rootProcessRoots.held, s)
	}
}
func rootTestCtx(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), d)
}
func waitRoot(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !predicate() {
		if time.Now().After(deadline) {
			t.Fatal("host barrier did not arrive")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRootProcessOwnerObserverRealChildAndFDTransfer(t *testing.T) {
	for _, kind := range []string{"owner", "observer"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := rootTestCtx(t, 3*time.Second)
			defer cancel()
			f := rootHostOps(t, kind, kind)
			p, e := newRootProcess(ctx, kind, "runtime", f.ops)
			if e != nil {
				t.Fatal(e)
			}
			if p.join() != nil {
				t.Fatal("actual host child did not join")
			}
			if f.route.handCalls != 1 || f.route.bindCalls != 1 || f.route.closeCalls != 1 || f.route.boundPID != f.cmd.Process.Pid {
				t.Fatal("route not bound to actual returned process")
			}
			if rootCount() != 0 {
				t.Fatal("local records not released")
			}
			if kind == "owner" {
				r, e := p.candidate()
				if e != nil || string(r.Bytes) != rootProbeRole || fmt.Sprintf("%x", r.SHA256) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
					t.Fatal("independent role golden mismatch")
				}
			}
		})
	}
}

func TestRootProcessOutputAndWaitFaults(t *testing.T) {
	for _, mode := range []string{"bad-role", "overflow", "stderr", "exit"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := rootTestCtx(t, 3*time.Second)
			defer cancel()
			f := rootHostOps(t, mode, "owner")
			p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
			if e != nil {
				t.Fatal(e)
			}
			r, e := p.candidate()
			if e == nil || len(r.Bytes) != 0 || strings.Contains(e.Error(), "canary") {
				t.Fatal("invalid/partial output escaped")
			}
			resetRootProcessTests(t)
		})
	}
	ctx, cancel := rootTestCtx(t, 3*time.Second)
	defer cancel()
	f := rootHostOps(t, "owner", "owner")
	actual := f.ops.h.wait
	f.ops.h.wait = func(c *exec.Cmd) (bool, error) { ok, e := actual(c); c.ProcessState = nil; return ok, e }
	p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
	if e != nil {
		t.Fatal(e)
	}
	if p.join() == nil || rootCount() != 1 {
		t.Fatal("Wait callback without real state accepted/discarded")
	}
	resetRootProcessTests(t)
}

func TestRootProcessFailedStartAndCloseOriginal(t *testing.T) {
	ctx, cancel := rootTestCtx(t, 3*time.Second)
	defer cancel()
	f := rootHostOps(t, "owner", "owner")
	f.ops.h.start = func(*exec.Cmd) error { return errors.New("private-start-canary") }
	p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
	if e != nil {
		t.Fatal(e)
	}
	if p.join() == nil || f.route.handCalls != 1 || f.route.bindCalls != 0 || f.route.closeCalls != 1 {
		t.Fatal("failed Start lost original/route cleanup")
	}
	resetRootProcessTests(t)
}

func TestRootProcessDelayedStartCancellationAndGC(t *testing.T) {
	ctx, cancel := rootTestCtx(t, 3*time.Second)
	f := rootHostOps(t, "owner", "owner")
	entered, release := make(chan struct{}), make(chan struct{})
	actual := f.ops.h.start
	f.ops.h.start = func(c *exec.Cmd) error { close(entered); <-release; return actual(c) }
	p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
	if e != nil {
		t.Fatal(e)
	}
	<-entered
	cancel()
	done := make(chan error, 1)
	go func() { done <- p.join() }()
	runtime.GC()
	if rootCount() != 1 || f.route.handCalls != 0 {
		t.Fatal("pending Start lost original/root")
	}
	select {
	case <-done:
		t.Fatal("cancel invented Start join")
	default:
	}
	close(release)
	if <-done == nil || f.route.handCalls != 1 {
		t.Fatal("late Start revived/forgot handoff")
	}
	resetRootProcessTests(t)
}

func TestRootProcessRouteBindingAndCloseUncertainty(t *testing.T) {
	for _, stage := range []string{"hand", "bind", "close"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := rootTestCtx(t, 3*time.Second)
			defer cancel()
			f := rootHostOps(t, "owner", "owner")
			base := f.ops.route
			f.ops.route = func(c context.Context) (rootLaunchRoute, error) {
				r, e := base(c)
				switch stage {
				case "hand":
					f.route.handErr = errCleanup
				case "bind":
					f.route.bindErr = errCleanup
				case "close":
					f.route.closeErr = errCleanup
				}
				return r, e
			}
			p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
			if e != nil {
				t.Fatal(e)
			}
			copyP := *p
			if copyP.join() == nil || p.join() == nil {
				t.Fatal("route failure revived through copy")
			}
			if f.route.closeCalls != 1 {
				t.Fatal("route closed twice")
			}
			if stage == "close" || stage == "hand" {
				if rootCount() != 1 {
					t.Fatal("uncertain route discarded")
				}
			}
			resetRootProcessTests(t)
		})
	}
}

func TestRootProcessPendingRouteAndGuardStayHeld(t *testing.T) {
	for _, stage := range []string{"factory", "guard", "bind", "close"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := rootTestCtx(t, 3*time.Second)
			f := rootHostOps(t, "owner", "owner")
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			barrier := func() { once.Do(func() { close(entered) }); <-release }
			if stage == "factory" {
				base := f.ops.route
				f.ops.route = func(c context.Context) (rootLaunchRoute, error) { barrier(); return base(c) }
			}
			if stage == "guard" {
				f.ops.guard = func(context.Context) error { barrier(); return nil }
			}
			if stage == "bind" || stage == "close" {
				base := f.ops.route
				f.ops.route = func(c context.Context) (rootLaunchRoute, error) {
					r, e := base(c)
					if stage == "bind" {
						f.route.bindHook = barrier
					} else {
						f.route.closeHook = barrier
					}
					return r, e
				}
			}
			done := make(chan error, 1)
			go func() {
				p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
				if p != nil {
					e = p.join()
				}
				done <- e
			}()
			<-entered
			cancel()
			runtime.GC()
			if rootCount() != 1 {
				t.Fatal("pending callback lost root")
			}
			select {
			case <-done:
				t.Fatal("pending callback joined early")
			default:
			}
			close(release)
			if <-done == nil {
				t.Fatal("late callback revived expired work")
			}
			resetRootProcessTests(t)
		})
	}
}

func TestRootProcessInheritedPipesDoNotProveDescendantJoin(t *testing.T) {
	ctx, cancel := rootTestCtx(t, 1500*time.Millisecond)
	defer cancel()
	f := rootHostOps(t, "owner", "owner")
	var holder *exec.Cmd
	actual := f.ops.h.start
	f.ops.h.start = func(c *exec.Cmd) error {
		// A second independently OWNED host child inherits these write ends.
		// Its real handle stays outside the component and is joined below; no
		// frame PID or FindProcess is used to reconstruct/signall it.
		holder = exec.Command(c.Path, "-test.run=^TestRootProcessProbe$", "--", "server-inherit")
		holder.Env = slices.Clone(c.Env)
		holder.Dir = c.Dir
		holder.Stdout = c.Stdout
		holder.Stderr = c.Stderr
		if e := holder.Start(); e != nil {
			return e
		}
		return actual(c)
	}
	p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
	if e != nil {
		t.Fatal(e)
	}
	if p.join() == nil || rootCount() != 1 {
		t.Fatal("inherited pipe timeout accepted/discarded")
	}
	if holder == nil || holder.Process == nil {
		t.Fatal("independent pipe holder absent")
	}
	_ = holder.Process.Kill()
	_ = holder.Wait()
	resetRootProcessTests(t)
}

func TestRootServerCombinedDiagnosticsAndOwnedStop(t *testing.T) {
	ctx, cancel := rootTestCtx(t, 3*time.Second)
	defer cancel()
	f := rootHostOps(t, "server", "server")
	p, e := newRootProcess(ctx, "server", "", f.ops)
	if e != nil {
		t.Fatal(e)
	}
	if p.started() != nil {
		t.Fatal("server Start not observed")
	}
	waitRoot(t, func() bool { p.state.mu.Lock(); defer p.state.mu.Unlock(); return p.state.diagnosticBytes == 131072 })
	if p.stopServer() != nil || p.join() != nil {
		t.Fatal("owned stop/EOF/Wait failed")
	}
	n, out, errHash, e := p.diagnostics()
	a := sha256.Sum256(bytes.Repeat([]byte{'o'}, 32768))
	b := sha256.Sum256(bytes.Repeat([]byte{'e'}, 98304))
	if e != nil || n != 131072 || out != fmt.Sprintf("%x", a) || errHash != fmt.Sprintf("%x", b) {
		t.Fatal("private diagnostic hashes/count mismatch")
	}
	if rootCount() != 0 {
		t.Fatal("server records retained after confirmed local joins")
	}
}

func TestRootServerOverflowEarlyExitAndStopFailure(t *testing.T) {
	for _, mode := range []string{"server-overflow", "server-early", "server"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := rootTestCtx(t, time.Second)
			defer cancel()
			f := rootHostOps(t, mode, "server")
			if mode == "server" {
				f.ops.stop = func(*os.Process) error { return errors.New("private-stop-canary") }
			}
			p, e := newRootProcess(ctx, "server", "", f.ops)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "server" {
				waitRoot(t, func() bool { p.state.mu.Lock(); defer p.state.mu.Unlock(); return p.state.diagnosticBytes > 0 })
				_ = p.stopServer()
			}
			if n, a, b, e := p.diagnostics(); e == nil || n != 0 || a != "" || b != "" {
				t.Fatal("failed server diagnostics published")
			}
			resetRootProcessTests(t)
		})
	}
}

func TestRootProcessPipePreparationFailureAndSourceGuards(t *testing.T) {
	for _, stage := range []string{"source", "pipe", "validate"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := rootTestCtx(t, 3*time.Second)
			defer cancel()
			f := rootHostOps(t, "owner", "owner")
			switch stage {
			case "source":
				f.ops.guard = func(context.Context) error { return errors.New("private-source-canary") }
			case "pipe":
				base := f.ops.h.pipe
				f.ops.h.pipe = func() (*os.File, *os.File, error) {
					r, w, e := base()
					if e == nil {
						e = errCleanup
					}
					return r, w, e
				}
			case "validate":
				f.ops.validate = func(*exec.Cmd, rootLaunchRoute) bool { return false }
			}
			p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
			if e == nil || p == nil || p.join() == nil || rootCount() != 0 {
				t.Fatal("known never-started preparation failure leaked/revived")
			}
		})
	}
}

func TestRootProcessNoUnboundedOrUnsupportedAdmission(t *testing.T) {
	f := rootHostOps(t, "owner", "owner")
	for _, ctx := range []context.Context{nil, context.Background()} {
		if p, e := newRootProcess(ctx, "owner", "runtime", f.ops); e == nil || p != nil {
			t.Fatal("unbounded process accepted")
		}
	}
	if p, e := newNativeRootHelper(context.Background(), nil, "owner", "runtime"); e == nil || p != nil {
		t.Fatal("unadmitted native launch accepted")
	}
	ctx, cancel := rootTestCtx(t, 6*time.Second)
	defer cancel()
	if p, e := newRootProcess(ctx, "owner", "runtime", f.ops); e == nil || p != nil {
		t.Fatal("helper five-second cap enlarged")
	}
	if _, e := rootRoleCandidate([]byte(rootProbeRole), "foreign"); e == nil {
		t.Fatal("foreign peer accepted")
	}
}

func TestRootProcessRevalidatesBeforeStartAndCannotRevive(t *testing.T) {
	ctx, cancel := rootTestCtx(t, 3*time.Second)
	defer cancel()
	f := rootHostOps(t, "owner", "owner")
	starts := 0
	f.ops.guard = func(context.Context) error {
		if f.cmd != nil {
			f.cmd.Env = append(f.cmd.Env, "UNADMITTED=x")
		}
		return nil
	}
	f.ops.h.start = func(c *exec.Cmd) error { starts++; return c.Start() }
	p, e := newRootProcess(ctx, "owner", "runtime", f.ops)
	if e != nil {
		t.Fatal(e)
	}
	if p.join() == nil || starts != 0 {
		t.Fatal("changed command reached Start")
	}
	resetRootProcessTests(t)
	f = rootHostOps(t, "owner", "owner")
	p, e = newRootProcess(ctx, "owner", "runtime", f.ops)
	if e != nil || p.join() != nil {
		t.Fatal("positive child failed")
	}
	p.state.fail()
	if p.join() == nil {
		t.Fatal("late failure revived cached join")
	}
	if r, e := p.candidate(); e == nil || len(r.Bytes) != 0 {
		t.Fatal("late failure exposed candidate")
	}
}

func TestRootServerConcurrentCopiesStopAndJoinOnce(t *testing.T) {
	ctx, cancel := rootTestCtx(t, 3*time.Second)
	defer cancel()
	f := rootHostOps(t, "server", "server")
	var mu sync.Mutex
	stops := 0
	actual := f.ops.stop
	f.ops.stop = func(p *os.Process) error { mu.Lock(); stops++; mu.Unlock(); return actual(p) }
	p, e := newRootProcess(ctx, "server", "", f.ops)
	if e != nil {
		t.Fatal(e)
	}
	waitRoot(t, func() bool { p.state.mu.Lock(); defer p.state.mu.Unlock(); return p.state.diagnosticBytes > 0 })
	copyP := *p
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	for _, owner := range []*rootProcess{p, &copyP} {
		wg.Add(1)
		go func(owner *rootProcess) {
			defer wg.Done()
			if e := owner.stopServer(); e != nil {
				errors <- e
				return
			}
			errors <- owner.join()
		}(owner)
	}
	wg.Wait()
	close(errors)
	for e := range errors {
		if e != nil {
			t.Fatal("concurrent copy failed", e)
		}
	}
	if stops != 1 || rootCount() != 0 {
		t.Fatal("stop/join duplicated or discarded")
	}
}
