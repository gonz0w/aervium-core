// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/hex"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"
)

func framedTest(t *testing.T, h hooks) (*client, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	c, e := startFramedClient(ctx, h)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.fail(); _ = c.join(); clearTest(t, c) })
	return c, ctx
}
func TestFramedBothPeersRealPipes(t *testing.T) {
	for _, peer := range []string{"aervium_runtime", "aervium_migrator"} {
		t.Run(peer, func(t *testing.T) {
			c, ctx := framedTest(t, factoryTest(t, "normal", peer))
			s, e := catalogworker.New(ctx, syntheticOwnerTest{c})
			if e != nil {
				t.Fatal(e)
			}
			out, e := catalogroles.Collect(ctx, peer, s)
			if e != nil || len(out.Bytes) != 1005 || hex.EncodeToString(out.SHA256[:]) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
				t.Fatal("framed artifact", e)
			}
			if !c.arrival.Complete() {
				t.Fatal("missing EOF validation")
			}
		})
	}
}
func TestArrivalFixtureChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "private-arrival-fixture" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	_, _ = os.Stdout.WriteString("{\"backend_pid\":4321,\"kind\":\"ready\"}\n")
	if mode == "unarmed" {
		_, _ = os.Stdout.WriteString("{")
	} else if mode == "early-eof" {
		os.Exit(0)
	} else {
		var b [1]byte
		_, _ = io.ReadFull(os.Stdin, b[:])
		if b[0] != '0' {
			os.Exit(8)
		}
		_, _ = os.Stdout.WriteString("{\"columns\":[\"peer\",\"identity_equal\",\"target_equal\",\"version_equal\",\"target_count\"],\"kind\":\"columns\"}\n{\"kind\":\"end\"}\n{")
	}
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
	os.Exit(0)
}
func arrivalFactoryTest(t *testing.T, mode string) hooks {
	t.Helper()
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	return defaults(func() (*exec.Cmd, error) {
		c := exec.Command(path, "-test.run=^TestArrivalFixtureChild$", "--", "private-arrival-fixture", mode)
		c.Dir = "/"
		c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
		return c, nil
	})
}
func TestFramedPausedConsumerFaults(t *testing.T) {
	for _, mode := range []string{"unarmed", "early-eof", "next-partial"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx := framedTest(t, arrivalFactoryTest(t, mode))
			if mode == "next-partial" {
				s, e := catalogworker.New(ctx, syntheticOwnerTest{c})
				if e != nil {
					t.Fatal(e)
				}
				_, _ = c.write(ctx, []byte{'0'})
				_ = s // Pause without consuming any reply.
			}
			<-c.outDone
			if c.join() != errCleanup {
				t.Fatal("prefetch accepted")
			}
			var b [1]byte
			if n, e := c.read(ctx, b[:]); n != 0 || e == nil {
				t.Fatal("failed queue delivered")
			}
			roots.Lock()
			_, held := roots.held[c]
			roots.Unlock()
			if !held {
				t.Fatal("failed root released")
			}
		})
	}
}
func TestFramedReplyBeforeWriteCommit(t *testing.T) {
	h := arrivalFactoryTest(t, "next-partial")
	written := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h.write = func(f *os.File, b []byte) (int, error) {
		n, e := f.Write(b)
		once.Do(func() { close(written) })
		<-release
		return n, e
	}
	c, ctx := framedTest(t, h)
	s, e := catalogworker.New(ctx, syntheticOwnerTest{c})
	if e != nil {
		t.Fatal(e)
	}
	_ = s
	done := make(chan error, 1)
	go func() { _, e := c.write(ctx, []byte{'0'}); done <- e }()
	<-written
	<-c.outDone // Actual child response observed while the full-write callback is held.
	c.mu.Lock()
	committed := c.command
	c.mu.Unlock()
	if committed != 0 {
		t.Fatal("uncommitted allowance")
	}
	close(release)
	if <-done == nil || c.join() != errCleanup {
		t.Fatal("delayed write revived")
	}
}
func TestFramedIncompleteWrites(t *testing.T) {
	for _, n := range []int{0, 1} {
		t.Run(string(rune('0'+n)), func(t *testing.T) {
			h := factoryTest(t, "normal", "aervium_runtime")
			h.write = func(*os.File, []byte) (int, error) {
				if n == 0 {
					return 0, nil
				}
				return 1, io.ErrShortWrite
			}
			c, ctx := framedTest(t, h)
			s, e := catalogworker.New(ctx, syntheticOwnerTest{c})
			if e != nil {
				t.Fatal(e)
			}
			_ = s
			if _, e := c.write(ctx, []byte{'0'}); e == nil {
				t.Fatal("write accepted")
			}
			if c.join() != errCleanup {
				t.Fatal("incomplete write cleanup")
			}
		})
	}
}

func TestFramedFragmentedRealPipes(t *testing.T) {
	h := factoryTest(t, "normal", "aervium_runtime")
	h.read = func(f *os.File, b []byte) (int, error) { return f.Read(b[:1]) }
	c, ctx := framedTest(t, h)
	s, e := catalogworker.New(ctx, syntheticOwnerTest{c})
	if e != nil {
		t.Fatal(e)
	}
	out, e := catalogroles.Collect(ctx, "aervium_runtime", s)
	if e != nil || len(out.Bytes) != 1005 {
		t.Fatal("one-byte fragmented child stream", e)
	}
}

func TestFramedJoinHoldsInflightWrite(t *testing.T) {
	h := arrivalFactoryTest(t, "next-partial")
	written := make(chan struct{})
	release := make(chan struct{})
	h.write = func(f *os.File, b []byte) (int, error) { n, e := f.Write(b); close(written); <-release; return n, e }
	c, ctx := framedTest(t, h)
	s, e := catalogworker.New(ctx, syntheticOwnerTest{c})
	if e != nil {
		t.Fatal(e)
	}
	_ = s
	writeDone := make(chan struct{})
	go func() { _, _ = c.write(ctx, []byte{'0'}); close(writeDone) }()
	<-written
	<-c.outDone
	<-c.startDone
	<-c.waitDone
	<-c.diagnosticDone
	<-c.watchDone
	joined := make(chan error, 1)
	go func() { joined <- c.join() }()
	// Even once all worker/reader/watch tasks finish, a held writer still owns
	// its temporary context watch and method lock. Join cannot claim completion.
	runtime.GC()
	runtime.Gosched()
	select {
	case <-joined:
		t.Fatal("join outlived its held writer")
	default:
	}
	close(release)
	<-writeDone
	if <-joined != errCleanup {
		t.Fatal("failed writer revived")
	}
}
