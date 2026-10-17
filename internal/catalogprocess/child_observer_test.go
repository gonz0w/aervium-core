// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/json"
	"errors"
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

const childObserverFramesTest = "{\"backend_pid\":5632,\"kind\":\"ready\"}\n{\"backend_present\":false,\"kind\":\"absent\"}\n{\"kind\":\"closed\"}\n"

type childObserverConnTest struct {
	net.Conn
	closes    atomic.Int32
	closeHook func()
	closeErr  error
}

func (c *childObserverConnTest) Close() error {
	c.closes.Add(1)
	if c.closeHook != nil {
		c.closeHook()
	}
	e := c.Conn.Close()
	if c.closeErr != nil {
		return c.closeErr
	}
	return e
}
func observerChildTest(t *testing.T, peer string) (*childCustody, *packetEndpoint, context.Context, context.CancelFunc, *syntheticInstalledBackend, bridgeBinding) {
	t.Helper()
	ctx, cancel := packetContextTest(t)
	p, root, _, backend, _, binding := childCustodyTest(t, ctx, "observer", peer)
	t.Cleanup(func() {
		childObserverRoots.Lock()
		var own []*childObserver
		for s := range childObserverRoots.held {
			if s.child == p {
				own = append(own, s)
			}
		}
		childObserverRoots.Unlock()
		for _, s := range own {
			s.fail()
			_ = s.finish()
			childObserverRoots.Lock()
			delete(childObserverRoots.held, s)
			childObserverRoots.Unlock()
		}
	})
	return p, root, ctx, cancel, backend, binding
}
func observerConnTest(t *testing.T) *childObserverConnTest {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return &childObserverConnTest{Conn: a}
}
func observerDriverTest(ctx context.Context, pid int64, c net.Conn, out io.Writer) error {
	if !liveContext(ctx) || pid != 4321 {
		return errClient
	}
	lines := strings.SplitAfter(childObserverFramesTest, "\n")
	for i, line := range lines[:3] {
		if i == 2 && c.Close() != nil {
			return errCleanup
		}
		if n, e := out.Write([]byte(line)); e != nil || n != len(line) {
			return errClient
		}
	}
	return nil
}
func TestChildObserverDriverBothPeersAndCloseOnce(t *testing.T) {
	for _, peer := range []string{"runtime", "migrator"} {
		t.Run(peer, func(t *testing.T) {
			p, root, ctx, _, _, binding := observerChildTest(t, peer)
			c := observerConnTest(t)
			dials := 0
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("admit")
			}
			r, e := p.observeDriver(childObserverOps{dial: func(context.Context) (net.Conn, error) { dials++; return c, nil }, driver: observerDriverTest})
			if e != nil || string(r.bytes) != childObserverFramesTest || dials != 1 || c.closes.Load() != 1 || p.close() != nil {
				t.Fatal("observer join", e, dials, c.closes.Load())
			}
			childObserverRoots.Lock()
			held := len(childObserverRoots.held)
			childObserverRoots.Unlock()
			if held != 0 {
				t.Fatal("successful observer retained")
			}
			if fmt.Sprintf("%v %#v", r, r) != "[child observer result redacted] [child observer result redacted]" {
				t.Fatal("result metadata escaped")
			}
		})
	}
}
func TestChildObserverNoDialBeforeAdmitAndEOF(t *testing.T) {
	for _, fault := range []string{"wrong-fixture", "wrong-target", "extra-admit", "missing-eof"} {
		t.Run(fault, func(t *testing.T) {
			p, root, ctx, cancel, _, binding := observerChildTest(t, "runtime")
			var dials atomic.Int32
			if fault == "wrong-fixture" {
				binding.fixture = strings.Repeat("c", 32)
			}
			if fault == "wrong-target" {
				binding.target = strings.Repeat("c", 64)
			}
			if fault == "extra-admit" || fault == "missing-eof" {
				b := map[string]any{"kind": "admit", "seq": int64(0), "fixture_id": binding.fixture, "attempt_id": binding.attempt, "peer": binding.peer, "target_sha256": binding.target, "backend_pid": int64(4321)}
				d, _ := ctx.Deadline()
				b["deadline_unix_ns"] = d.UnixNano()
				data, e := json.Marshal(b)
				if e != nil {
					t.Fatal(e)
				}
				data = append(data, '\n')
				if root.send(ctx, data) != nil {
					t.Fatal("send")
				}
				if fault == "extra-admit" {
					_ = root.send(ctx, data)
					_ = root.shutdown(ctx)
				}
			} else if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("send")
			}
			done := make(chan error, 1)
			go func() {
				_, e := p.observeDriver(childObserverOps{dial: func(context.Context) (net.Conn, error) { dials.Add(1); return nil, errClient }, driver: observerDriverTest})
				done <- e
			}()
			if fault == "missing-eof" {
				cancel()
			}
			if e := <-done; e == nil || dials.Load() != 0 {
				t.Fatal("dial before authenticated EOF", e)
			}
		})
	}
}
func TestChildObserverDriverAndOutputFaults(t *testing.T) {
	for _, fault := range []string{"dial-nil", "partial-dial", "driver-error", "missing-close", "close-error", "empty", "extra-frame", "early-closed", "present", "partial-frame", "output-overflow", "source-after-ready"} {
		t.Run(fault, func(t *testing.T) {
			p, root, ctx, _, backend, binding := observerChildTest(t, "runtime")
			c := observerConnTest(t)
			if fault == "close-error" {
				c.closeErr = errors.New("private-close-canary")
			}
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("admit")
			}
			driverCalls := 0
			r, e := p.observeDriver(childObserverOps{dial: func(context.Context) (net.Conn, error) {
				if fault == "dial-nil" {
					return nil, errClient
				}
				if fault == "partial-dial" {
					return c, errClient
				}
				return c, nil
			}, driver: func(work context.Context, pid int64, raw net.Conn, out io.Writer) error {
				driverCalls++
				switch fault {
				case "driver-error":
					_ = raw.Close()
					return errors.New("private-driver-canary")
				case "missing-close":
					_, _ = io.WriteString(out, childObserverFramesTest)
					return nil
				case "empty":
					_ = raw.Close()
					return nil
				case "extra-frame":
					_ = raw.Close()
					_, _ = io.WriteString(out, childObserverFramesTest+"{\"kind\":\"closed\"}\n")
					return nil
				case "early-closed":
					_ = raw.Close()
					_, _ = io.WriteString(out, "{\"kind\":\"closed\"}\n")
					return nil
				case "present":
					_ = raw.Close()
					_, _ = io.WriteString(out, strings.ReplaceAll(childObserverFramesTest, "false", "true"))
					return nil
				case "partial-frame":
					_ = raw.Close()
					_, _ = io.WriteString(out, "{\"kind\":")
					return nil
				case "output-overflow":
					_ = raw.Close()
					_, _ = out.Write(make([]byte, 1537))
					return nil
				case "source-after-ready":
					_, _ = io.WriteString(out, "{\"backend_pid\":5632,\"kind\":\"ready\"}\n")
					backend.files[2].mu.Lock()
					backend.files[2].row.inode++
					backend.files[2].mu.Unlock()
				}
				return observerDriverTest(work, pid, raw, out)
			}})
			if e == nil || len(r.bytes) != 0 || p.close() == nil {
				t.Fatal("failed observer published", fault, e)
			}
			if fault == "dial-nil" {
				if c.closes.Load() != 0 || driverCalls != 0 {
					t.Fatal("nil dial reached driver")
				}
			} else if c.closes.Load() != 1 {
				t.Fatal("partial/driver close not exactly once", c.closes.Load())
			}
			if fault == "partial-dial" && driverCalls != 0 {
				t.Fatal("partial dial reached driver")
			}
		})
	}
}
func TestChildObserverPendingDialAndDriverCancellation(t *testing.T) {
	for _, stage := range []string{"dial", "driver", "close"} {
		t.Run(stage, func(t *testing.T) {
			p, root, ctx, cancel, _, binding := observerChildTest(t, "runtime")
			c := observerConnTest(t)
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("admit")
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			block := func() { once.Do(func() { close(entered); <-release }) }
			if stage == "close" {
				c.closeHook = block
			}
			type answer struct {
				r childObserverResult
				e error
			}
			done := make(chan answer, 1)
			go func() {
				r, e := p.observeDriver(childObserverOps{dial: func(context.Context) (net.Conn, error) {
					if stage == "dial" {
						block()
					}
					return c, nil
				}, driver: func(work context.Context, pid int64, raw net.Conn, out io.Writer) error {
					if stage == "driver" {
						block()
					}
					return observerDriverTest(work, pid, raw, out)
				}})
				done <- answer{r, e}
			}()
			<-entered
			cancel()
			runtime.GC()
			childObserverRoots.Lock()
			held := len(childObserverRoots.held)
			childObserverRoots.Unlock()
			if held != 1 {
				t.Fatal("pending callback lost root")
			}
			select {
			case <-done:
				t.Fatal("pending callback fabricated")
			default:
			}
			close(release)
			v := <-done
			if v.e == nil || len(v.r.bytes) != 0 || c.closes.Load() != 1 {
				t.Fatal("late nil revived", v.e, c.closes.Load())
			}
		})
	}
}
func TestChildObserverFinalSourceCloseGatesPublication(t *testing.T) {
	for _, abort := range []bool{false, true} {
		t.Run(fmt.Sprint(abort), func(t *testing.T) {
			p, root, ctx, cancel, backend, binding := observerChildTest(t, "runtime")
			c := observerConnTest(t)
			entered, release := make(chan struct{}), make(chan struct{})
			backend.files[2].mu.Lock()
			backend.files[2].closeHook = func() { close(entered); <-release }
			backend.files[2].mu.Unlock()
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("admit")
			}
			type answer struct {
				r childObserverResult
				e error
			}
			done := make(chan answer, 1)
			go func() {
				r, e := p.observeDriver(childObserverOps{dial: func(context.Context) (net.Conn, error) { return c, nil }, driver: observerDriverTest})
				done <- answer{r, e}
			}()
			<-entered
			if abort {
				cancel()
			}
			runtime.GC()
			select {
			case <-done:
				t.Fatal("published before source Close")
			default:
			}
			close(release)
			v := <-done
			if abort {
				if v.e == nil || len(v.r.bytes) != 0 {
					t.Fatal("late close revived")
				}
			} else if v.e != nil || string(v.r.bytes) != childObserverFramesTest {
				t.Fatal("normal final close", v.e)
			}
		})
	}
}

func TestChildObserverPendingOutputGuardJoinsBeforeReturn(t *testing.T) {
	p, root, ctx, cancel, backend, binding := observerChildTest(t, "runtime")
	c := observerConnTest(t)
	if sendObserverAdmission(ctx, root, binding, 4321) != nil {
		t.Fatal("admit")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var outputDone chan struct{}
	type answer struct {
		r childObserverResult
		e error
	}
	done := make(chan answer, 1)
	go func() {
		r, e := p.observeDriver(childObserverOps{dial: func(context.Context) (net.Conn, error) { return c, nil }, driver: func(_ context.Context, _ int64, raw net.Conn, out io.Writer) error {
			backend.files[2].mu.Lock()
			backend.files[2].readHook = func() { once.Do(func() { close(entered); <-release }) }
			backend.files[2].mu.Unlock()
			outputDone = make(chan struct{})
			go func() { defer close(outputDone); _, _ = io.WriteString(out, childObserverFramesTest) }()
			<-entered
			_ = raw.Close()
			return nil
		}})
		done <- answer{r, e}
	}()
	<-entered
	cancel()
	runtime.GC()
	select {
	case <-done:
		t.Fatal("pending output/guard was fabricated")
	default:
	}
	close(release)
	v := <-done
	<-outputDone
	if v.e == nil || len(v.r.bytes) != 0 || c.closes.Load() != 1 {
		t.Fatal("late output revived")
	}
}
func TestChildObserverAdmissionDeadlineRetainedThroughSourceClose(t *testing.T) {
	p, root, ctx, _, backend, binding := observerChildTest(t, "runtime")
	c := observerConnTest(t)
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if sendObserverAdmission(short, root, binding, 4321) != nil {
		t.Fatal("admit")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	backend.files[2].mu.Lock()
	backend.files[2].closeHook = func() { close(entered); <-release }
	backend.files[2].mu.Unlock()
	type answer struct {
		r childObserverResult
		e error
	}
	done := make(chan answer, 1)
	go func() {
		r, e := p.observeDriver(childObserverOps{dial: func(context.Context) (net.Conn, error) { return c, nil }, driver: observerDriverTest})
		done <- answer{r, e}
	}()
	<-entered
	<-short.Done()
	if !liveContext(ctx) {
		t.Fatal("outer context expired")
	}
	childObserverRoots.Lock()
	held := len(childObserverRoots.held)
	childObserverRoots.Unlock()
	if held != 1 {
		t.Fatal("pending final join lost root")
	}
	close(release)
	v := <-done
	if v.e == nil || len(v.r.bytes) != 0 {
		t.Fatal("shorter admission wall renewed")
	}
}
