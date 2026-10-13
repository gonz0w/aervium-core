// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
)

// Independently encoded child messages do not use production schemas/encoders.
func TestFixtureChild(t *testing.T) {
	if len(os.Args) < 4 || os.Args[len(os.Args)-3] != "private-process-fixture" {
		return
	}
	mode, peer := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	frame := func(v map[string]any) {
		if json.NewEncoder(os.Stdout).Encode(v) != nil {
			os.Exit(9)
		}
	}
	if mode == "descendant" {
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		os.Exit(0)
	}
	if mode == "hold" {
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		os.Exit(0)
	}
	if mode == "bytes" || mode == "overflow" {
		n := 16384
		if mode == "overflow" {
			n++
		}
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, n))
		var b [5]byte
		_, _ = io.ReadFull(os.Stdin, b[:])
		_, _ = io.ReadAll(io.LimitReader(os.Stdin, 1))
		os.Exit(0)
	}
	if mode == "stderr" {
		_, _ = os.Stderr.WriteString("private-stderr-canary")
		os.Exit(0)
	}
	if mode == "exit" {
		os.Exit(7)
	}
	frame(map[string]any{"backend_pid": 4321, "kind": "ready"})
	for i := 0; i < 4; i++ {
		var command [1]byte
		expected := "0123"
		if _, e := io.ReadFull(os.Stdin, command[:]); e != nil || command[0] != expected[i] {
			os.Exit(8)
		}
		names := [][]string{{"peer", "identity_equal", "target_equal", "version_equal", "target_count"}, {"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent"}, {"forbidden_membership"}, {"forbidden_setting"}}
		frame(map[string]any{"columns": names[i], "kind": "columns"})
		if i == 0 {
			frame(map[string]any{"cells": []any{peer, true, true, true, int64(1)}, "kind": "row"})
		}
		if i == 1 {
			for _, name := range []string{"aervium_storage_owner", "aervium_runtime", "aervium_bookkeeping_executor", "aervium_migrator"} {
				frame(map[string]any{"cells": []any{name, false, false, false, false, name == "aervium_runtime" || name == "aervium_migrator", false, false, int64(-1), true, true}, "kind": "row"})
			}
		}
		frame(map[string]any{"kind": "end"})
	}
	var b [1]byte
	if _, e := io.ReadFull(os.Stdin, b[:]); e != nil || b[0] != 'C' {
		os.Exit(8)
	}
	if n, e := os.Stdin.Read(b[:]); n != 0 || e != io.EOF {
		os.Exit(8)
	}
	frame(map[string]any{"kind": "closed"})
	os.Exit(0)
}
func factoryTest(t *testing.T, mode, peer string) hooks {
	t.Helper()
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	return defaults(func() (*exec.Cmd, error) {
		c := exec.Command(path, "-test.run=^TestFixtureChild$", "--", "private-process-fixture", mode, peer)
		c.Dir = "/"
		c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
		return c, nil
	})
}
func newTest(t *testing.T, mode string, h *hooks) (*client, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	f := factoryTest(t, mode, "aervium_runtime")
	if h != nil {
		f = *h
	}
	c, e := startClient(ctx, f)
	if e != nil {
		t.Fatalf("start: %v", e)
	}
	t.Cleanup(func() { c.fail(); _ = c.join(); clearTest(t, c) })
	return c, ctx
}

// No production reset exists. Test teardown separately joins all controlled
// children/descendants and then clears only its own already-joined client root.
func clearTest(t *testing.T, c *client) {
	t.Helper()
	for _, done := range []<-chan struct{}{c.startDone, c.waitDone, c.outDone, c.diagnosticDone, c.watchDone} {
		select {
		case <-done:
		default:
			t.Fatal("test attempted release before task join")
		}
	}
	roots.Lock()
	delete(roots.held, c)
	roots.Unlock()
}

type syntheticOwnerTest struct{ c *client }

func (o syntheticOwnerTest) Read(ctx context.Context, b []byte) (int, error) { return o.c.read(ctx, b) }
func (o syntheticOwnerTest) Write(ctx context.Context, b []byte) (int, error) {
	return o.c.write(ctx, b)
}
func (o syntheticOwnerTest) Finish(context.Context, int64, bool) error { return o.c.join() } // synthetic scheduling only
func TestBothPeersRealPipes(t *testing.T) {
	for _, peer := range []string{"aervium_runtime", "aervium_migrator"} {
		t.Run(peer, func(t *testing.T) {
			h := factoryTest(t, "normal", peer)
			c, ctx := newTest(t, "normal", &h)
			s, e := catalogworker.New(ctx, syntheticOwnerTest{c})
			if e != nil {
				t.Fatal(e)
			}
			out, e := catalogroles.Collect(ctx, peer, s)
			if e != nil || len(out.Bytes) != 1005 || hex.EncodeToString(out.SHA256[:]) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" || sha256.Sum256(out.Bytes) != out.SHA256 {
				t.Fatalf("real pipe stream: %v", e)
			}
			roots.Lock()
			_, held := roots.held[c]
			roots.Unlock()
			if held {
				t.Fatal("clean client remained held")
			}
		})
	}
}
func TestOutputAndStderrFaults(t *testing.T) {
	for _, mode := range []string{"bytes", "overflow", "stderr", "exit"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx := newTest(t, mode, nil)
			if mode == "bytes" {
				data := make([]byte, 16384)
				if _, e := io.ReadFull(readerTest{c, ctx}, data); e != nil || !bytes.Equal(data, bytes.Repeat([]byte{'x'}, 16384)) {
					t.Fatal("inclusive cap")
				}
				for _, b := range []byte("0123C") {
					if _, e := c.write(ctx, []byte{b}); e != nil {
						t.Fatal(e)
					}
				}
				var b [1]byte
				if n, e := c.read(ctx, b[:]); n != 0 || e != io.EOF {
					t.Fatal("exact cap EOF")
				}
				if c.join() != nil {
					t.Fatal("cap client failed")
				}
			} else {
				<-c.outDone
				<-c.diagnosticDone
				if c.join() != errCleanup {
					t.Fatal("fault accepted")
				}
				roots.Lock()
				_, held := roots.held[c]
				roots.Unlock()
				if !held {
					t.Fatal("failed attempt released")
				}
			}
			if strings.Contains(fmt.Sprintf("%+v %#v", c, c), "canary") {
				t.Fatal("diagnostic leak")
			}
		})
	}
}

type readerTest struct {
	c   *client
	ctx context.Context
}

func (r readerTest) Read(p []byte) (int, error) { return r.c.read(r.ctx, p) }
func TestPartialPreparationAndCloseHistory(t *testing.T) {
	for index := 0; index < 3; index++ {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			h := factoryTest(t, "normal", "aervium_runtime")
			var calls int
			var closed atomic.Int32
			h.pipe = func() (*os.File, *os.File, error) {
				r, w, e := os.Pipe()
				i := calls
				calls++
				if i == index {
					return r, w, errors.New("private-pipe-canary")
				}
				return r, w, e
			}
			h.close = func(f *os.File) error { closed.Add(1); return f.Close() }
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c, e := startClient(ctx, h)
			if c == nil || e != errCleanup || c.join() != errCleanup || closed.Load() != int32(2*(index+1)) {
				t.Fatal("partial resource ownership")
			}
			clearTest(t, c)
		})
	}
	h := factoryTest(t, "normal", "aervium_runtime")
	var count atomic.Int32
	h.close = func(f *os.File) error { count.Add(1); _ = f.Close(); return errors.New("private-close-canary") }
	c, _ := newTest(t, "normal", &h)
	c.fail()
	if c.join() != errCleanup || count.Load() != 6 {
		t.Fatal("close error not held")
	}
	for _, e := range c.ends {
		if e.finish() != errCleanup {
			t.Fatal("earlier close lost")
		}
	}
	if count.Load() != 6 {
		t.Fatal("duplicate underlying close")
	}
}
func TestHeldStartWaitAndGC(t *testing.T) {
	for _, point := range []string{"start", "wait"} {
		t.Run(point, func(t *testing.T) {
			h := factoryTest(t, "hold", "aervium_runtime")
			entered, release := make(chan struct{}), make(chan struct{})
			if point == "start" {
				h.start = func(cmd *exec.Cmd) error { e := cmd.Start(); close(entered); <-release; return e }
			} else {
				h.wait = func(cmd *exec.Cmd) (bool, error) {
					e := cmd.Wait()
					close(entered)
					<-release
					return cmd.ProcessState != nil && cmd.ProcessState.Success(), e
				}
			}
			c, _ := newTest(t, "hold", &h)
			if point == "start" {
				<-entered
			} else {
				<-c.startDone
			}
			c.fail()
			if point == "wait" {
				<-entered
			}
			done := make(chan error, 1)
			go func() { done <- c.join() }()
			for i := 0; i < 3; i++ {
				runtime.GC()
			}
			roots.Lock()
			held := len(roots.held) == 1
			roots.Unlock()
			if !held {
				t.Fatal("root lost through GC")
			}
			select {
			case <-done:
				t.Fatal("unjoined task released")
			default:
			}
			close(release)
			if <-done != errCleanup {
				t.Fatal("late result revived attempt")
			}
		})
	}
}
func TestDeadlineAndCommandFailures(t *testing.T) {
	for _, mode := range []string{"cancel", "earlier", "wrong", "after-C", "partial-start", "missing-state"} {
		t.Run(mode, func(t *testing.T) {
			fixtureMode := "hold"
			if mode == "after-C" || mode == "missing-state" {
				fixtureMode = "normal"
			}
			h := factoryTest(t, fixtureMode, "aervium_runtime")
			if mode == "partial-start" {
				h.start = func(cmd *exec.Cmd) error { _ = cmd.Start(); return errors.New("private-start-canary") }
			}
			if mode == "missing-state" {
				h.wait = func(cmd *exec.Cmd) (bool, error) { _ = cmd.Wait(); return false, nil }
			}
			c, ctx := newTest(t, "hold", &h)
			<-c.startDone
			switch mode {
			case "earlier":
				short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
				defer cancel()
				var b [1]byte
				_, _ = c.read(short, b[:])
			case "cancel":
				op, cancel := context.WithCancel(ctx)
				cancel()
				var b [1]byte
				_, _ = c.read(op, b[:])
			case "wrong":
				_, _ = c.write(ctx, []byte{'1'})
			case "after-C":
				for _, b := range []byte("0123C") {
					_, _ = c.write(ctx, []byte{b})
				}
				_, _ = c.write(ctx, []byte{'C'})
			case "missing-state":
				for _, b := range []byte("0123C") {
					if _, e := c.write(ctx, []byte{b}); e != nil {
						t.Fatal(e)
					}
				}
				<-c.waitDone
			default:
				c.fail()
			}
			if c.join() != errCleanup {
				t.Fatal("terminal failure revived")
			}
		})
	}
}
func TestConcurrentJoinAndBusyRegistry(t *testing.T) {
	c, ctx := newTest(t, "hold", nil)
	if second, e := startClient(ctx, factoryTest(t, "normal", "aervium_runtime")); second != nil || e != errCleanup {
		t.Fatal("overlap admitted")
	}
	c.fail()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Go(func() {
			if c.join() != errCleanup {
				t.Error("copied join succeeded")
			}
		})
	}
	wg.Wait()
	if strings.Contains(fmt.Sprintf("%#v", c), "Process") {
		t.Fatal("private process exposed")
	}
}

func TestInheritedPipeHolderKeepsFailedRoot(t *testing.T) {
	h := factoryTest(t, "exit", "aervium_runtime")
	controlRead, controlWrite, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	holder := exec.Command(path, "-test.run=^TestFixtureChild$", "--", "private-process-fixture", "descendant", "aervium_runtime")
	holder.Dir = "/"
	holder.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	holder.Stdin = controlRead
	var holderStarted bool
	h.start = func(cmd *exec.Cmd) error {
		holder.Stdout = cmd.Stdout
		holder.Stderr = cmd.Stderr
		if e := holder.Start(); e != nil {
			return e
		}
		holderStarted = true
		_ = controlRead.Close()
		return cmd.Start()
	}
	c, _ := newTest(t, "exit", &h)
	<-c.startDone
	if !holderStarted {
		t.Fatal("controlled inherited writer did not start")
	}
	if c.join() != errCleanup {
		t.Fatal("main child reap admitted foreign writer")
	}
	roots.Lock()
	_, held := roots.held[c]
	roots.Unlock()
	if !held {
		t.Fatal("unknown writer released root")
	}
	if _, e := controlWrite.Write([]byte{'x'}); e != nil {
		t.Fatal(e)
	}
	_ = controlWrite.Close()
	if e := holder.Wait(); e != nil {
		t.Fatal(e)
	}
	roots.Lock()
	_, held = roots.held[c]
	roots.Unlock()
	if !held {
		t.Fatal("late holder exit revived/released attempt")
	}
}

func TestBlockedCloseAndKillRemainJoined(t *testing.T) {
	for _, point := range []string{"close", "kill"} {
		t.Run(point, func(t *testing.T) {
			h := factoryTest(t, "hold", "aervium_runtime")
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			if point == "kill" {
				h.kill = func(p *os.Process) error { once.Do(func() { close(entered) }); <-release; return p.Kill() }
			} else {
				h.close = func(f *os.File) error { once.Do(func() { close(entered); <-release }); return f.Close() }
			}
			c, _ := newTest(t, "hold", &h)
			if point == "kill" {
				<-c.startDone
				c.fail()
			}
			<-entered
			done := make(chan error, 1)
			go func() { done <- c.join() }()
			runtime.GC()
			roots.Lock()
			_, held := roots.held[c]
			roots.Unlock()
			if !held {
				t.Fatal("blocked callback lost custody")
			}
			select {
			case <-done:
				t.Fatal("blocked callback was not joined")
			default:
			}
			close(release)
			if <-done != errCleanup {
				t.Fatal("late callback returned success")
			}
		})
	}
}

func TestRawReaderFailuresAndMissingStartup(t *testing.T) {
	for _, mode := range []string{"zero", "negative", "oversized", "bytes-error", "nil-start"} {
		t.Run(mode, func(t *testing.T) {
			h := factoryTest(t, "normal", "aervium_runtime")
			var stdout *os.File
			var pipes int
			h.pipe = func() (*os.File, *os.File, error) {
				r, w, e := os.Pipe()
				if pipes == 1 {
					stdout = r
				}
				pipes++
				return r, w, e
			}
			h.read = func(f *os.File, p []byte) (int, error) {
				if f != stdout {
					return f.Read(p)
				}
				switch mode {
				case "zero":
					return 0, nil
				case "negative":
					return -1, nil
				case "oversized":
					return len(p) + 1, nil
				case "bytes-error":
					n, _ := f.Read(p)
					return n, io.ErrUnexpectedEOF
				}
				return f.Read(p)
			}
			if mode == "nil-start" {
				h.start = func(*exec.Cmd) error { return nil }
			}
			c, ctx := newTest(t, "normal", &h)
			var b [1]byte
			if n, e := c.read(ctx, b[:]); n != 0 || e != errClient {
				t.Fatal("read error exposed partial result")
			}
			if c.join() != errCleanup {
				t.Fatal("reader/Start failure accepted")
			}
		})
	}
}
