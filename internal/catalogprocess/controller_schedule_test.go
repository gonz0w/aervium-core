// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
)

// The production Arrival deliberately rejects bytes observed before write
// commit, including replies from a fast real child. These controller fixtures
// exercise later lifecycle boundaries, so schedule their observations explicitly.
// Real reads, writes, framing, subprocesses and cancellation remain in use. This
// test-only scheduling seam supplies no production or native timing authority.
type controllerArrivalTest struct {
	catalogworker.Arrival
	mu   sync.Mutex
	gate chan struct{}
}

func (a *controllerArrivalTest) Observe(b []byte) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	data, err := a.Arrival.Observe(b)
	if err == nil {
		for _, command := range "0123C" {
			if a.CanCommand(byte(command)) {
				a.gate = make(chan struct{})
				break
			}
		}
	}
	return data, err
}

func (a *controllerArrivalTest) Commit(command byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.Arrival.Commit(command); err != nil {
		return err
	}
	close(a.gate)
	return nil
}

func controllerFramedClientTest(ctx context.Context, h hooks) (*client, error) {
	arrival := &controllerArrivalTest{gate: make(chan struct{})}
	close(arrival.gate) // ready needs no command
	var stdout *os.File
	pipe, read := h.pipe, h.read
	pipes := 0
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
			arrival.mu.Lock()
			gate := arrival.gate
			arrival.mu.Unlock()
			select {
			case <-gate:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		return n, err
	}
	return start(ctx, h, arrival, false)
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

// A preceding failure can prevent the callback entirely. Do not turn a useful
// failure into a package-wide timeout; release any possible late callback before
// Fatal invokes the fixture's synchronous cleanup.
func awaitControllerCallbackTest(t *testing.T, p *fixtureController, entered, release chan struct{}, done <-chan error) {
	t.Helper()
	select {
	case <-entered:
		return
	case err := <-done:
		close(release)
		t.Fatalf("controller ended before callback: %v", err)
	case <-p.state.ctx.Done():
		close(release)
		t.Fatalf("controller canceled before callback: %v", p.state.ctx.Err())
	}
}

func TestControllerReplyScheduleWaitsForSuccessfulCommit(t *testing.T) {
	for _, starter := range []struct {
		name  string
		start func(context.Context, hooks) (*client, error)
	}{
		{"controller", controllerFramedClientTest},
		{"host-fixture", func(ctx context.Context, h hooks) (*client, error) {
			return startFramedClient(ctx, committedFixtureHooksTest(h))
		}},
	} {
		t.Run(starter.name, func(t *testing.T) {
			for _, failedWrite := range []bool{false, true} {
				t.Run(map[bool]string{false: "success", true: "failed-write"}[failedWrite], func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					h := factoryTest(t, "normal", "aervium_runtime")
					write, read, pipe := h.write, h.read, h.pipe
					readReply, release := make(chan struct{}), make(chan struct{})
					var once sync.Once
					var stdout *os.File
					pipes := 0
					h.pipe = func() (*os.File, *os.File, error) {
						r, w, err := pipe()
						if pipes == 1 {
							stdout = r
						}
						pipes++
						return r, w, err
					}
					var writing sync.Mutex
					pending := false
					h.write = func(f *os.File, b []byte) (int, error) {
						if len(b) != 1 || b[0] != '0' {
							return write(f, b)
						}
						writing.Lock()
						pending = true
						writing.Unlock()
						n, err := write(f, b)
						select {
						case <-release:
						case <-ctx.Done():
							return 0, ctx.Err()
						}
						if failedWrite {
							return 0, io.ErrClosedPipe
						}
						return n, err
					}
					h.read = func(f *os.File, b []byte) (int, error) {
						n, err := read(f, b)
						writing.Lock()
						active := pending
						writing.Unlock()
						if f == stdout && n > 0 && active {
							once.Do(func() { close(readReply) })
						}
						return n, err
					}
					c, err := starter.start(ctx, h)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { cancel(); _ = c.join(); clearTest(t, c) })
					done := make(chan error, 1)
					go func() {
						session, err := catalogworker.New(ctx, syntheticOwnerTest{c})
						if err == nil {
							_, err = catalogroles.Collect(ctx, "aervium_runtime", session)
						}
						done <- err
					}()
					select {
					case <-readReply:
					case err := <-done:
						close(release)
						t.Fatalf("finished before delayed write: %v", err)
					case <-ctx.Done():
						close(release)
						t.Fatal("missing real child reply")
					}
					c.mu.Lock()
					uncommitted := c.command == 0 && c.err == nil && c.arrival.CanCommand('0')
					c.mu.Unlock()
					close(release)
					if !uncommitted {
						t.Fatal("reply observed before successful write commit")
					}
					if err := <-done; (err != nil) != failedWrite {
						t.Fatalf("failed write=%v result=%v", failedWrite, err)
					}
				})
			}
		})
	}
}
