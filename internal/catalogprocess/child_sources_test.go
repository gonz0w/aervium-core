// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"runtime"
	"sync"
	"testing"
)

// The frozen real worker has no synthetic hash preimage. Only this test helper
// substitutes typed tool metadata AFTER the real metadata parsers. Production
// newChildSources always parses and verifies every actual tool unchanged.
func syntheticChildSourcesTest(t *testing.T, ctx context.Context, b *syntheticInstalledBackend, bundle installedBundle) (*childSources, error) {
	t.Helper()
	p, e := registerChildSources(ctx, b.ops().open)
	if e != nil {
		return nil, e
	}
	t.Cleanup(func() {
		_ = p.close()
		childSourceRoots.Lock()
		delete(childSourceRoots.held, p.state)
		childSourceRoots.Unlock()
	})
	s := p.state
	s.opMu.Lock()
	e = s.metadata()
	if e == nil {
		s.bundle = bundle
		e = s.acquireRest()
	}
	s.opMu.Unlock()
	if e != nil {
		s.fail()
	}
	return p, e
}
func childSourceBackendTest(t *testing.T) (*syntheticInstalledBackend, installedBundle, installedSeed, installedTarget) {
	t.Helper()
	b, bundle, seed, wire, target := installedSourceFixture(t)
	b.data[childTargetPath] = wire
	return b, bundle, seed, target
}
func TestChildSourcesHeldInventoryAndCopies(t *testing.T) {
	ctx, _ := packetContextTest(t)
	b, bundle, _, target := childSourceBackendTest(t)
	p, e := syntheticChildSourcesTest(t, ctx, b, bundle)
	if e != nil {
		t.Fatal(e)
	}
	if p.state.target != target || p.guard() != nil || len(p.state.records) != 13 {
		t.Fatal("held source linkage")
	}
	for _, f := range b.files {
		f.mu.Lock()
		path, reads := f.row.path, f.reads
		f.mu.Unlock()
		if path == "/etc/pwd.db" && reads != 0 {
			t.Fatal("read private password metadata source")
		}
		if path == installedPGData || path == installedFilePaths[0] {
			t.Fatal("opened private PGDATA")
		}
	}
	copyP := *p
	if copyP.close() != nil || p.close() != nil {
		t.Fatal("copy cleanup")
	}
	for _, f := range b.files {
		f.mu.Lock()
		closes := f.closes
		f.mu.Unlock()
		if closes != 1 {
			t.Fatal("close not exactly once", closes)
		}
	}
	childSourceRoots.Lock()
	_, held := childSourceRoots.held[p.state]
	childSourceRoots.Unlock()
	if held {
		t.Fatal("confirmed local resources held")
	}
}
func TestChildSourcesProductionConstructorRejectsSyntheticWorker(t *testing.T) {
	ctx, _ := packetContextTest(t)
	b, _, _, _ := childSourceBackendTest(t)
	p, e := newChildSources(ctx, b.ops().open)
	if p == nil || e == nil {
		t.Fatal("synthetic tool metadata entered production constructor")
	}
	if p.close() == nil {
		t.Fatal("failed constructor clean")
	}
	childSourceRoots.Lock()
	delete(childSourceRoots.held, p.state)
	childSourceRoots.Unlock()
}
func TestChildSourcesEveryHeldRecordRejectsRestoration(t *testing.T) {
	for i := 0; i < 13; i++ {
		t.Run(installedToolNames[i%5], func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			b, bundle, _, _ := childSourceBackendTest(t)
			p, e := syntheticChildSourcesTest(t, ctx, b, bundle)
			if e != nil {
				t.Fatal(e)
			}
			f := b.files[i]
			f.mu.Lock()
			old := f.row.inode
			f.row.inode++
			f.mu.Unlock()
			if p.guard() == nil {
				t.Fatal("held record substitution accepted", i)
			}
			f.mu.Lock()
			f.row.inode = old
			f.mu.Unlock()
			copyP := *p
			if copyP.guard() == nil || p.close() == nil {
				t.Fatal("restoration revived failed source")
			}
		})
	}
}
func TestChildSourcesContentAndInventoryPolicy(t *testing.T) {
	for _, mode := range []string{"content", "inventory", "target", "metadata-read", "source-open", "nil-open", "close"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := packetContextTest(t)
			b, bundle, _, _ := childSourceBackendTest(t)
			if mode == "source-open" {
				b.openFault = func(p installedSourcePolicy, _ *syntheticInstalledFile) error {
					if p.row.path == installedToolPaths[0] {
						return errInstalled
					}
					return nil
				}
			}
			if mode == "nil-open" {
				p, e := newChildSources(ctx, func(context.Context, installedSourcePolicy) (installedHeldSource, error) { return nil, errInstalled })
				if p == nil || e == nil {
					t.Fatal("nil partial")
				}
				childSourceRoots.Lock()
				_, held := childSourceRoots.held[p.state]
				delete(childSourceRoots.held, p.state)
				childSourceRoots.Unlock()
				if !held {
					t.Fatal("uncertainty forgotten")
				}
				return
			}
			p, e := syntheticChildSourcesTest(t, ctx, b, bundle)
			if mode == "source-open" {
				if e == nil || p == nil || p.close() == nil {
					t.Fatal("partial open accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "content":
				b.files[3].mu.Lock()
				b.files[3].data[0] ^= 1
				b.files[3].mu.Unlock()
			case "inventory":
				b.files[8].mu.Lock()
				b.files[8].data[0] ^= 1
				b.files[8].mu.Unlock()
			case "target":
				b.files[2].mu.Lock()
				b.files[2].data[0] ^= 1
				b.files[2].mu.Unlock()
			case "metadata-read":
				b.files[11].mu.Lock()
				reads := b.files[11].reads
				b.files[11].mu.Unlock()
				if reads != 0 {
					t.Fatal("pwd.db read")
				}
				if p.guard() != nil || p.close() != nil {
					t.Fatal("metadata-only guard")
				}
				return
			case "close":
				b.files[3].closeErr = errCleanup
				if p.close() == nil {
					t.Fatal("close uncertainty clean")
				}
				childSourceRoots.Lock()
				_, held := childSourceRoots.held[p.state]
				childSourceRoots.Unlock()
				if !held {
					t.Fatal("unknown close released")
				}
				return
			}
			if p.guard() == nil || p.close() == nil {
				t.Fatal("source fault accepted")
			}
		})
	}
}
func TestChildSourcesPendingReadAndCloseRetained(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	b, bundle, _, _ := childSourceBackendTest(t)
	p, e := syntheticChildSourcesTest(t, ctx, b, bundle)
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	b.files[3].readHook = func() { once.Do(func() { close(entered); <-release }) }
	guarded := make(chan error, 1)
	go func() { guarded <- p.guard() }()
	<-entered
	cancel()
	copyP := *p
	closed := make(chan error, 1)
	go func() { closed <- copyP.close() }()
	runtime.GC()
	childSourceRoots.Lock()
	_, held := childSourceRoots.held[p.state]
	childSourceRoots.Unlock()
	if !held {
		t.Fatal("pending read forgotten")
	}
	select {
	case <-closed:
		t.Fatal("read return fabricated")
	default:
	}
	close(release)
	if <-guarded == nil || <-closed == nil {
		t.Fatal("late read revived")
	}
}
func TestChildSourcesPendingOpenAndUnknownClose(t *testing.T) {
	ctx, cancel := packetContextTest(t)
	b, _, _, _ := childSourceBackendTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	b.openHook = func() { once.Do(func() { close(entered); <-release }) }
	done := make(chan *childSources, 1)
	go func() { p, _ := newChildSources(ctx, b.ops().open); done <- p }()
	<-entered
	cancel()
	runtime.GC()
	childSourceRoots.Lock()
	held := len(childSourceRoots.held)
	childSourceRoots.Unlock()
	if held != 1 {
		t.Fatal("not rooted before open")
	}
	close(release)
	p := <-done
	if p == nil || p.close() == nil {
		t.Fatal("late open revived")
	}
	for _, f := range b.files {
		if f.closes != 1 {
			t.Fatal("partial source not joined")
		}
	}
	childSourceRoots.Lock()
	delete(childSourceRoots.held, p.state)
	childSourceRoots.Unlock()
}
func TestChildTargetObservationNeverReplacesRootExpectations(t *testing.T) {
	_, bundle, seed, _ := childSourceBackendTest(t)
	base, _, _, _ := installedTestChain(t)
	m := installedTestMap(t, base["target"])
	m["seed_sha256"] = seed.digest
	b := installedTestWire(t, m)
	observed, e := observeInstalledTarget(b, bundle, seed)
	if e != nil {
		t.Fatal(e)
	}
	want := observed
	want.server.pid++
	if _, e = parseInstalledTarget(b, want, bundle, seed); e == nil {
		t.Fatal("observed PID became root handle authority")
	}
}
