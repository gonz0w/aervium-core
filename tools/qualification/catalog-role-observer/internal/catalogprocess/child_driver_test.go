// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/roleobserver"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func childPGXEnvironmentTest(t *testing.T) {
	t.Helper()
	old := os.Environ()
	os.Clearenv()
	for _, v := range []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"} {
		k, x, _ := strings.Cut(v, "=")
		if os.Setenv(k, x) != nil {
			t.Fatal("environment")
		}
	}
	t.Cleanup(func() {
		os.Clearenv()
		for _, v := range old {
			k, x, _ := strings.Cut(v, "=")
			_ = os.Setenv(k, x)
		}
	})
}
func TestChildPGXBothPeersAndFalseQuery(t *testing.T) {
	childPGXEnvironmentTest(t)
	for _, peer := range []string{"runtime", "migrator"} {
		t.Run(peer, func(t *testing.T) {
			p, root, ctx, _, _, binding := observerChildTest(t, peer)
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("admit")
			}
			client, server := net.Pipe()
			defer server.Close()
			serverDone := make(chan struct{})
			go driverServerTest(server, "normal", serverDone)
			c := &childObserverConnTest{Conn: client}
			dials := 0
			r, e := observeChildPGX(p, func(context.Context) (net.Conn, error) { dials++; return c, nil })
			<-serverDone
			// Server emits 5632 as ready PID. Frames are an independent literal oracle.
			expected := "{\"backend_pid\":5632,\"kind\":\"ready\"}\n{\"backend_present\":false,\"kind\":\"absent\"}\n{\"kind\":\"closed\"}\n"
			if e != nil || string(r.bytes) != expected || dials != 1 || c.closes.Load() != 1 || p.close() != nil {
				t.Fatal("actual pgx child", e, dials, c.closes.Load(), string(r.bytes))
			}
		})
	}
}
func TestChildPGXPresentAndDriverCloseFaultSuppress(t *testing.T) {
	childPGXEnvironmentTest(t)
	for _, fault := range []string{"present", "raw-close", "source-close", "ambient-env"} {
		t.Run(fault, func(t *testing.T) {
			p, root, ctx, _, backend, binding := observerChildTest(t, "runtime")
			if sendObserverAdmission(ctx, root, binding, 4321) != nil {
				t.Fatal("admit")
			}
			client, server := net.Pipe()
			defer server.Close()
			serverDone := make(chan struct{})
			mode := "normal"
			if fault == "present" {
				mode = "present"
			}
			go driverServerTest(server, mode, serverDone)
			c := &childObserverConnTest{Conn: client}
			if fault == "raw-close" {
				c.closeErr = io.ErrClosedPipe
			}
			if fault == "source-close" {
				backend.files[2].mu.Lock()
				backend.files[2].closeErr = errCleanup
				backend.files[2].mu.Unlock()
			}
			if fault == "ambient-env" {
				_ = os.Setenv("PGHOST", "private-canary")
				defer os.Unsetenv("PGHOST")
			}
			r, e := observeChildPGX(p, func(context.Context) (net.Conn, error) { return c, nil })
			<-serverDone
			if e == nil || len(r.bytes) != 0 || c.closes.Load() != 1 {
				t.Fatal("driver fault published", fault, e, c.closes.Load())
			}
		})
	}
}

type blockedChildPGXConnTest struct {
	net.Conn
	entered, release chan struct{}
	once             atomic.Bool
}

func (c *blockedChildPGXConnTest) Close() error {
	if c.once.CompareAndSwap(false, true) {
		close(c.entered)
		<-c.release
	}
	return c.Conn.Close()
}
func TestChildPGXCleanupPendingCannotRevive(t *testing.T) {
	childPGXEnvironmentTest(t)
	p, root, ctx, cancel, _, binding := observerChildTest(t, "runtime")
	if sendObserverAdmission(ctx, root, binding, 4321) != nil {
		t.Fatal("admit")
	}
	client, server := net.Pipe()
	defer server.Close()
	serverDone := make(chan struct{})
	go driverServerTest(server, "normal", serverDone)
	entered, release := make(chan struct{}), make(chan struct{})
	raw := &blockedChildPGXConnTest{Conn: client, entered: entered, release: release}
	type answer struct {
		r childObserverResult
		e error
	}
	done := make(chan answer, 1)
	go func() {
		r, e := observeChildPGX(p, func(context.Context) (net.Conn, error) { return raw, nil })
		done <- answer{r, e}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("driver close not entered")
	}
	cancel()
	select {
	case <-done:
		t.Fatal("driver Close fabricated")
	default:
	}
	close(release)
	v := <-done
	<-serverDone
	if v.e == nil || len(v.r.bytes) != 0 {
		t.Fatal("late real driver close revived")
	}
}

func TestChildPGXOwnedSocketNamespaceBothPeers(t *testing.T) {
	childPGXEnvironmentTest(t)
	for _, peer := range []string{"runtime", "migrator"} {
		for _, fault := range []string{"normal", "namespace-after-driver", "namespace-close"} {
			t.Run(peer+"/"+fault, func(t *testing.T) {
				p, root, ctx, _, _, binding := observerChildTest(t, peer)
				if sendObserverAdmission(ctx, root, binding, 4321) != nil {
					t.Fatal("admit")
				}
				client, server := net.Pipe()
				defer server.Close()
				serverDone := make(chan struct{})
				go driverServerTest(server, "normal", serverDone)
				sources := &observerSocketSourcesTest{}
				if fault == "namespace-close" {
					sources.closeErr = errCleanup
				}
				var socket *observerSocket
				r, e := p.observeDriver(childObserverOps{
					dial: func(work context.Context) (net.Conn, error) {
						var e error
						socket, e = newObserverSocket(work, p.state.sources.state.target, observerSocketOps{hold: func(context.Context, installedTarget) (observerSocketSources, error) { return sources, nil }, dial: func(context.Context) (net.Conn, error) { return client, nil }, inspect: func(net.Conn, installedTarget) error { return nil }})
						socketKeepTest(t, socket)
						if socket == nil {
							return nil, e
						}
						return socket, e
					},
					driver: func(work context.Context, pid int64, c net.Conn, out io.Writer) error {
						e := roleobserver.Observe(work, pid, c, out)
						if fault == "namespace-after-driver" {
							sources.mu.Lock()
							sources.fault = true
							sources.mu.Unlock()
						}
						return e
					},
					guard: func(work context.Context, stage string) error {
						if socket == nil {
							if stage == "before-observer-dial" {
								return nil
							}
							return errInstalled
						}
						return socket.guard(work)
					},
					close: func() error {
						if socket == nil {
							return nil
						}
						return socket.finish()
					},
				})
				<-serverDone
				if fault == "normal" {
					if e != nil || string(r.bytes) != childObserverFramesTest {
						t.Fatal("real driver/socket composition", e)
					}
				} else if e == nil || len(r.bytes) != 0 {
					t.Fatal("namespace fault published", fault)
				}
			})
		}
	}
}
func TestChildPGXNativeInvalidContextNeverDials(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if r, e := collectNativeChildObserver(ctx, "runtime"); e == nil || len(r.bytes) != 0 {
			t.Fatal("invalid native composition")
		}
	}
}
