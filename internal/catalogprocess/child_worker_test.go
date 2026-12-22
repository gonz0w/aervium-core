// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The actual fixed path is NEVER executed on this host. Only this private Start
// seam temporarily substitutes the already existing independent test child;
// source/kernel/parent/ACL/packet metadata remains synthetic throughout.
func childWorkerHooksTest(t *testing.T, ctx context.Context, peer, mode string) (hooks, *atomic.Int32) {
	t.Helper()
	starts := new(atomic.Int32)
	h := defaults(func() (*exec.Cmd, error) { return childWorkerCommand(ctx, peer) })
	h.start = func(c *exec.Cmd) error {
		d, _ := ctx.Deadline()
		if !childWorkerCommandMatches(c, peer, d) {
			t.Error("unvalidated Start command")
			return errClient
		}
		f, e := factoryTest(t, mode, childWorkerPeer(peer)).command()
		if e != nil {
			return e
		}
		path, args := c.Path, c.Args
		c.Path, c.Args = f.Path, f.Args
		starts.Add(1)
		e = c.Start()
		c.Path, c.Args = path, args
		return e
	}
	return h, starts
}
func keepChildWorkerTest(t *testing.T, c *client) {
	t.Helper()
	if c != nil {
		t.Cleanup(func() { c.fail(); _ = c.join(); clearTest(t, c) })
	}
}
func TestChildWorkerCommandExactAndOverrideRefusal(t *testing.T) {
	for _, peer := range []string{"runtime", "migrator"} {
		ctx, _ := packetContextTest(t)
		d, _ := ctx.Deadline()
		c, e := childWorkerCommand(ctx, peer)
		if e != nil || !childWorkerCommandMatches(c, peer, d) || c.Process != nil || c.Stdin != nil || c.Stdout != nil || c.Stderr != nil || c.Args[2] != strconv.FormatInt(d.UnixNano(), 10) {
			t.Fatal("fixed command")
		}
	}
	ctx, _ := packetContextTest(t)
	d, _ := ctx.Deadline()
	for _, v := range []struct {
		name   string
		change func(*exec.Cmd)
	}{
		{"path", func(c *exec.Cmd) { c.Path = "/bin/echo" }},
		{"argv0", func(c *exec.Cmd) { c.Args[0] = "worker" }},
		{"peer", func(c *exec.Cmd) { c.Args[1] = "postgres" }},
		{"deadline", func(c *exec.Cmd) { c.Args[2] = "0" + c.Args[2] }},
		{"extra-argv", func(c *exec.Cmd) { c.Args = append(c.Args, "override") }},
		{"env", func(c *exec.Cmd) { c.Env = append(c.Env, "PGHOST=private") }},
		{"env-order", func(c *exec.Cmd) { slices.Reverse(c.Env) }},
		{"cwd", func(c *exec.Cmd) { c.Dir = "/tmp" }},
		{"credential", func(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{} }},
		{"extra-fd", func(c *exec.Cmd) { c.ExtraFiles = []*os.File{os.Stdin} }},
		{"cancel", func(c *exec.Cmd) { c.Cancel = func() error { return nil } }},
		{"wait-delay", func(c *exec.Cmd) { c.WaitDelay = time.Millisecond }},
		{"lookup-error", func(c *exec.Cmd) { c.Err = errors.New("private-error-canary") }},
	} {
		t.Run(v.name, func(t *testing.T) {
			c, e := childWorkerCommand(ctx, "runtime")
			if e != nil {
				t.Fatal(e)
			}
			v.change(c)
			if childWorkerCommandMatches(c, "runtime", d) {
				t.Fatal("override accepted")
			}
			var starts atomic.Int32
			h := defaults(func() (*exec.Cmd, error) { return c, nil })
			h.start = func(*exec.Cmd) error { starts.Add(1); return nil }
			p, e := startChildWorker(ctx, "runtime", func(context.Context, string) error { return nil }, h)
			keepChildWorkerTest(t, p)
			if e == nil || starts.Load() != 0 {
				t.Fatal("override reached Start")
			}
		})
	}
	for _, peer := range []string{"", "postgres", "aervium_runtime", "RUNTIME"} {
		if _, e := childWorkerCommand(ctx, peer); e == nil {
			t.Fatal("peer accepted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, bad := range []context.Context{nil, context.Background(), canceled} {
		if _, e := childWorkerCommand(bad, "runtime"); e == nil {
			t.Fatal("context accepted")
		}
	}
}
func TestChildWorkerBothPeersCollectionAndFinalJoin(t *testing.T) {
	for _, peer := range []string{"runtime", "migrator"} {
		t.Run(peer, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			p, root, _, _, capture, binding := childCustodyTest(t, ctx, "owner", peer)
			ids, e := capture.value.identities()
			if e != nil {
				t.Fatal(e)
			}
			w, e := newPacketDialogue(ctx, root, bridgeRoot, binding, ids, func(context.Context, string) error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				w.state.fail()
				_ = w.finish()
				dialogueRoots.Lock()
				delete(dialogueRoots.held, w.state)
				dialogueRoots.Unlock()
			}) // controlled test root only, after runRoot has returned
			rootDone := make(chan error, 1)
			go func() { rootDone <- w.runRoot(func(context.Context, int64) error { return nil }) }()
			var stages []string
			result, e := p.collect(func(work context.Context) (*client, error) {
				h, starts := childWorkerHooksTest(t, work, peer, "normal")
				c, e := startChildWorker(work, peer, func(ctx context.Context, stage string) error {
					stages = append(stages, stage)
					return p.state.guard(ctx, stage)
				}, fastChildReplyHooksTest(work, h))
				keepChildWorkerTest(t, c)
				if starts.Load() != 1 {
					t.Error("Start not joined exactly once")
				}
				return c, e
			})
			re := <-rootDone
			if e != nil || re != nil || string(result.Bytes) != rootProbeRole || sha256.Sum256(result.Bytes) != result.SHA256 {
				t.Fatal("collection", e, re)
			}
			if !slices.Equal(stages, []string{"before-worker-preparation", "before-worker-start", "after-worker-start"}) {
				t.Fatal("actual Start guard order", stages)
			}
			if p.close() != nil || root.counts != [2]int{7, 7} {
				t.Fatal("final joins/accounting")
			}
			childCustodyRoots.Lock()
			_, held := childCustodyRoots.held[p.state]
			childCustodyRoots.Unlock()
			if held {
				t.Fatal("successful child retained")
			}
			again, e := p.collect(nil)
			if e == nil || len(again.Bytes) != 0 {
				t.Fatal("second collection revived")
			}
		})
	}
}
func TestChildWorkerStartGuardFaults(t *testing.T) {
	for _, stage := range []string{"before-worker-preparation", "before-worker-start", "after-worker-start"} {
		t.Run(stage, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			h, starts := childWorkerHooksTest(t, ctx, "runtime", "normal")
			var seen []string
			c, e := startChildWorker(ctx, "runtime", func(_ context.Context, s string) error {
				seen = append(seen, s)
				if s == stage {
					return errInstalled
				}
				return nil
			}, h)
			keepChildWorkerTest(t, c)
			if e == nil || c == nil || c.join() == nil {
				t.Fatal("fault revived")
			}
			want := int32(0)
			if stage == "after-worker-start" {
				want = 1
			}
			if starts.Load() != want {
				t.Fatal("unexpected Start", starts.Load())
			}
			if seen[len(seen)-1] != stage {
				t.Fatal("missing guard")
			}
			if want == 1 {
				c.mu.Lock()
				reaped := c.waitReaped
				c.mu.Unlock()
				if !reaped {
					t.Fatal("actual child not reaped")
				}
			}
		})
	}
}
func TestChildWorkerMutationBetweenPreparationAndStart(t *testing.T) {
	ctx, _ := packetContextTest(t)
	h, starts := childWorkerHooksTest(t, ctx, "runtime", "normal")
	command := h.command
	var c *exec.Cmd
	h.command = func() (*exec.Cmd, error) { var e error; c, e = command(); return c, e }
	pipe := h.pipe
	n := 0
	h.pipe = func() (*os.File, *os.File, error) {
		n++
		if n == 3 {
			c.Env = append(c.Env, "PWD=/private")
		}
		return pipe()
	}
	p, e := startChildWorker(ctx, "runtime", func(context.Context, string) error { return nil }, h)
	keepChildWorkerTest(t, p)
	if e == nil || p == nil || starts.Load() != 0 || p.join() == nil {
		t.Fatal("changed command reached Start")
	}
}
func TestChildWorkerPendingStartCancellationRetainsActualJoin(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	h, starts := childWorkerHooksTest(t, ctx, "runtime", "normal")
	entered, release := make(chan struct{}), make(chan struct{})
	realStart := h.start
	h.start = func(c *exec.Cmd) error { close(entered); <-release; return realStart(c) }
	type answer struct {
		c *client
		e error
	}
	done := make(chan answer, 1)
	go func() {
		c, e := startChildWorker(ctx, "runtime", func(context.Context, string) error { return nil }, h)
		done <- answer{c, e}
	}()
	<-entered
	cancel()
	runtime.GC()
	roots.Lock()
	held := len(roots.held)
	roots.Unlock()
	if held != 1 {
		t.Fatal("pending Start lost root")
	}
	select {
	case <-done:
		t.Fatal("factory returned before actual Start")
	default:
	}
	close(release)
	v := <-done
	keepChildWorkerTest(t, v.c)
	if v.e == nil || v.c == nil || starts.Load() != 1 || v.c.join() == nil {
		t.Fatal("late actual Start revived")
	}
	v.c.mu.Lock()
	reaped := v.c.waitReaped
	v.c.mu.Unlock()
	if !reaped {
		t.Fatal("late process not actually reaped")
	}
}
func TestChildWorkerPendingPostStartGuardCannotReturnEarly(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	h, starts := childWorkerHooksTest(t, ctx, "runtime", "normal")
	entered, release := make(chan struct{}), make(chan struct{})
	type answer struct {
		c *client
		e error
	}
	done := make(chan answer, 1)
	go func() {
		c, e := startChildWorker(ctx, "runtime", func(_ context.Context, s string) error {
			if s == "after-worker-start" {
				close(entered)
				<-release
			}
			return nil
		}, h)
		done <- answer{c, e}
	}()
	<-entered
	cancel()
	runtime.GC()
	select {
	case <-done:
		t.Fatal("post-Start guard was fabricated")
	default:
	}
	close(release)
	v := <-done
	keepChildWorkerTest(t, v.c)
	if v.e == nil || starts.Load() != 1 || v.c.join() == nil {
		t.Fatal("post-cancel guard nil revived")
	}
}
func TestChildWorkerPartialStartAndClientFailures(t *testing.T) {
	for _, mode := range []string{"partial-start", "stderr", "exit", "pipe-close", "wait"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			childMode := "normal"
			if mode == "stderr" || mode == "exit" {
				childMode = mode
			}
			h, _ := childWorkerHooksTest(t, ctx, "runtime", childMode)
			if mode == "partial-start" {
				start := h.start
				h.start = func(c *exec.Cmd) error { _ = start(c); return errors.New("private-spawn-canary") }
			}
			if mode == "pipe-close" {
				closeFile := h.close
				var once sync.Once
				h.close = func(f *os.File) error {
					e := closeFile(f)
					bad := false
					once.Do(func() { bad = true })
					if bad {
						return errCleanup
					}
					return e
				}
			}
			if mode == "wait" {
				wait := h.wait
				h.wait = func(c *exec.Cmd) (bool, error) { _, _ = wait(c); return false, errors.New("private-wait-canary") }
			}
			c, e := startChildWorker(ctx, "runtime", func(context.Context, string) error { return nil }, h)
			keepChildWorkerTest(t, c)
			if c == nil {
				t.Fatal("partial client lost")
			}
			if e == nil {
				c.fail()
			}
			if c.join() == nil {
				t.Fatal("failed client joined successfully")
			}
			c.mu.Lock()
			reaped := c.waitReaped
			c.mu.Unlock()
			if !reaped {
				t.Fatal("actual process not reaped")
			}
		})
	}
}
func TestChildWorkerCollectionSuppressesLateSourceCloseAndStreamFault(t *testing.T) {
	for _, fault := range []string{"source-close", "stderr", "exit", "before-start-source", "after-start-source"} {
		t.Run(fault, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			p, root, _, backend, capture, binding := childCustodyTest(t, ctx, "owner", "runtime")
			if fault == "source-close" {
				backend.files[2].mu.Lock()
				backend.files[2].closeErr = errCleanup
				backend.files[2].mu.Unlock()
			}
			ids, e := capture.value.identities()
			if e != nil {
				t.Fatal(e)
			}
			w, e := newPacketDialogue(ctx, root, bridgeRoot, binding, ids, func(context.Context, string) error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				w.state.fail()
				_ = w.finish()
				dialogueRoots.Lock()
				delete(dialogueRoots.held, w.state)
				dialogueRoots.Unlock()
			}) // controlled test root only, after runRoot has returned
			rootDone := make(chan error, 1)
			go func() { rootDone <- w.runRoot(func(context.Context, int64) error { return nil }) }()
			var actual *client
			r, e := p.collect(func(work context.Context) (*client, error) {
				mode := "normal"
				if fault == "stderr" || fault == "exit" {
					mode = fault
				}
				h, _ := childWorkerHooksTest(t, work, "runtime", mode)
				if fault == "source-close" {
					h = fastChildReplyHooksTest(work, h)
				}
				guard := func(ctx context.Context, stage string) error {
					if fault == "before-start-source" && stage == "before-worker-start" || fault == "after-start-source" && stage == "after-worker-start" {
						backend.files[2].mu.Lock()
						backend.files[2].row.inode++
						backend.files[2].mu.Unlock()
					}
					return p.state.guard(ctx, stage)
				}
				c, e := startChildWorker(work, "runtime", guard, h)
				actual = c
				keepChildWorkerTest(t, c)
				return c, e
			})
			rootErr := <-rootDone
			if e == nil || len(r.Bytes) != 0 || r.SHA256 != [32]byte{} {
				t.Fatal("provisional result escaped", fault)
			}
			if actual == nil {
				t.Fatal("missing worker")
			}
			if joinErr := actual.join(); fault == "source-close" {
				if rootErr != nil || joinErr != nil {
					t.Fatal("exchange failed before injected source close", rootErr, joinErr)
				}
			} else if joinErr == nil {
				t.Fatal("failed worker joined successfully", fault)
			}
			if p.close() == nil {
				t.Fatal("failed child close revived")
			}
		})
	}
}

// A failed read cannot be treated as a successful worker just because Start
// returned nil. This also exercises actual close/Wait independently of stdout.
func TestChildWorkerReaderFailureAfterActualStart(t *testing.T) {
	ctx, _ := packetContextTest(t)
	h, _ := childWorkerHooksTest(t, ctx, "runtime", "normal")
	read := h.read
	var once sync.Once
	h.read = func(f *os.File, b []byte) (int, error) {
		bad := false
		once.Do(func() { bad = true })
		if bad {
			return 0, io.ErrUnexpectedEOF
		}
		return read(f, b)
	}
	c, _ := startChildWorker(ctx, "runtime", func(context.Context, string) error { return nil }, h)
	keepChildWorkerTest(t, c)
	if c == nil || c.join() == nil {
		t.Fatal("reader fault revived")
	}
}

// Exercise Fatal's Goexit/defer ordering with actual synchronous source cleanup.
// The unreleased case models the old fixture and is rescued by this test itself;
// neither a failed assertion nor Goexit can leave its callback blocked.
func TestChildWorkerFinalSourceJoinEarlyFailureCleanup(t *testing.T) {
	for _, releaseOnExit := range []bool{false, true} {
		t.Run(strconv.FormatBool(releaseOnExit), func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			backend, bundle, _, _ := childSourceBackendTest(t)
			sources, err := syntheticChildSourcesTest(t, ctx, backend, bundle)
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock() // rescue even the deliberately unreleased old ordering
			backend.files[2].mu.Lock()
			backend.files[2].closeHook = func() { close(entered); <-release }
			backend.files[2].mu.Unlock()
			closed := make(chan struct{})
			go func() { _ = sources.close(); close(closed) }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("source close did not reach callback", ctx.Err())
			}
			trigger := errors.New("injected root exchange failure")
			reported := make(chan error, 1)
			cleaning, done := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(done)
				defer func() { close(cleaning); _ = sources.close() }()
				if releaseOnExit {
					defer unblock()
				}
				reported <- trigger
				runtime.Goexit() // the termination used by testing.T.Fatal
			}()
			if err := <-reported; err != trigger {
				t.Fatal("original exchange error lost", err)
			}
			<-cleaning
			if !releaseOnExit {
				select {
				case <-done:
					t.Fatal("old cleanup unexpectedly bypassed pending source close")
				default:
				}
				unblock() // recover the demonstrated old deadlock
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("early failure hung synchronous cleanup", ctx.Err())
			}
			<-closed
			unblock() // the normal release and deferred release must be idempotent
		})
	}
}

// Force the synthetic child's first query reply to reach the pipe reader while
// the real write is still pending. The ready frame has already been consumed
// before command 0 is sent. Join the write before handing bytes to Arrival
// so collection tests exercise the later worker and source joins. The raw
// early-reply rejection is covered by TestFramedReplyBeforeWriteCommit.
func fastChildReplyHooksTest(ctx context.Context, h hooks) hooks {
	write, read := h.write, h.read
	writing, reply := make(chan struct{}), make(chan struct{})
	signalReply := sync.OnceFunc(func() { close(reply) })
	h.write = func(f *os.File, b []byte) (int, error) {
		if string(b) != "0" {
			return write(f, b)
		}
		close(writing)
		n, err := write(f, b)
		if n == 1 && err == nil {
			select {
			case <-reply:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		return n, err
	}
	h.read = func(f *os.File, b []byte) (int, error) {
		n, err := read(f, b)
		if n > 0 {
			select {
			case <-writing:
				signalReply()
			default:
			}
		}
		return n, err
	}
	return committedFixtureHooksTest(h)
}

func TestChildWorkerFinalSourceJoinCannotPublishEarly(t *testing.T) {
	for _, abort := range []bool{false, true} {
		t.Run(strconv.FormatBool(abort), func(t *testing.T) {
			ctx, cancel := packetContextTest(t)
			p, root, _, backend, capture, binding := childCustodyTest(t, ctx, "owner", "runtime")
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			// Fatal calls Goexit: release the callback before synchronous Cleanup,
			// including failures before the normal final-source release below.
			defer unblock()
			backend.files[2].mu.Lock()
			backend.files[2].closeHook = func() { close(entered); <-release }
			backend.files[2].mu.Unlock()
			ids, e := capture.value.identities()
			if e != nil {
				t.Fatal(e)
			}
			w, e := newPacketDialogue(ctx, root, bridgeRoot, binding, ids, func(context.Context, string) error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				w.state.fail()
				_ = w.finish()
				dialogueRoots.Lock()
				delete(dialogueRoots.held, w.state)
				dialogueRoots.Unlock()
			})
			rootDone := make(chan error, 1)
			go func() { rootDone <- w.runRoot(func(context.Context, int64) error { return nil }) }()
			type answer struct {
				n   int
				sum [32]byte
				e   error
			}
			done := make(chan answer, 1)
			go func() {
				r, e := p.collect(func(work context.Context) (*client, error) {
					h, _ := childWorkerHooksTest(t, work, "runtime", "normal")
					c, e := startChildWorker(work, "runtime", p.state.guard, fastChildReplyHooksTest(work, h))
					keepChildWorkerTest(t, c)
					return c, e
				})
				done <- answer{len(r.Bytes), r.SHA256, e}
			}()
			<-entered
			if e := <-rootDone; e != nil {
				t.Fatal("normal root exchange", e)
			}
			if abort {
				cancel()
			}
			runtime.GC()
			childCustodyRoots.Lock()
			_, held := childCustodyRoots.held[p.state]
			childCustodyRoots.Unlock()
			if !held {
				t.Fatal("pending final close lost root")
			}
			select {
			case <-done:
				t.Fatal("result published before source Close returned")
			default:
			}
			unblock()
			v := <-done
			if abort {
				if v.e == nil || v.n != 0 || v.sum != [32]byte{} {
					t.Fatal("late nil revived canceled final close")
				}
			} else if v.e != nil || v.n != 1005 {
				t.Fatal("normal final close", v.e)
			}
			for _, f := range backend.files {
				f.mu.Lock()
				n := f.closes
				f.mu.Unlock()
				if n != 1 {
					t.Fatal("source join not exactly once", n)
				}
			}
		})
	}
}

func TestChildWorkerCommandMutationInsideGuardRefusesStart(t *testing.T) {
	ctx, _ := packetContextTest(t)
	h, starts := childWorkerHooksTest(t, ctx, "runtime", "normal")
	command := h.command
	var cmd *exec.Cmd
	h.command = func() (*exec.Cmd, error) { var e error; cmd, e = command(); return cmd, e }
	c, e := startChildWorker(ctx, "runtime", func(_ context.Context, stage string) error {
		if stage == "before-worker-start" {
			cmd.Args[1] = "postgres"
		}
		return nil
	}, h)
	keepChildWorkerTest(t, c)
	if e == nil || c == nil || starts.Load() != 0 || c.join() == nil {
		t.Fatal("guard changed command reached actual Start")
	}
}
