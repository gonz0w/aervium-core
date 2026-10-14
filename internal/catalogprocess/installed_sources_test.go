// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// All source/kernel/ACL/target metadata below is SYNTHETIC. No host callback,
// passed fixture byte digest or fake file object establishes native authority.
type syntheticInstalledFile struct {
	mu                            sync.Mutex
	row                           installedFile
	data                          []byte
	reads, closes, maxRead        int
	observeErr, readErr, closeErr error
	readHook, closeHook           func()
}

func (f *syntheticInstalledFile) observe() (installedFile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.row, f.observeErr
}
func (f *syntheticInstalledFile) readAt(b []byte, off int64) (int, error) {
	f.mu.Lock()
	f.reads++
	f.maxRead = max(f.maxRead, len(b))
	hook := f.readHook
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return 0, f.readErr
	}
	if off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(b, f.data[off:])
	if off+int64(n) == int64(len(f.data)) {
		return n, io.EOF
	}
	return n, nil
}
func (f *syntheticInstalledFile) close() error {
	f.mu.Lock()
	f.closes++
	h := f.closeHook
	f.mu.Unlock()
	if h != nil {
		h()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closeErr
}

type syntheticInstalledBackend struct {
	mu                 sync.Mutex
	data               map[string][]byte
	files              []*syntheticInstalledFile
	root               localidentity.Credentials
	rootErr            error
	openFault          func(installedSourcePolicy, *syntheticInstalledFile) error
	sealFault          func(*syntheticInstalledFile) error
	openHook, sealHook func()
	seals              int
}

func (b *syntheticInstalledBackend) ops() installedSourceOps {
	return installedSourceOps{
		root: func() (localidentity.Credentials, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			c := b.root
			c.Groups = slices.Clone(c.Groups)
			return c, b.rootErr
		},
		open: func(_ context.Context, p installedSourcePolicy) (installedHeldSource, error) {
			b.mu.Lock()
			r := p.row
			r.sha = ""
			if !p.pinnedStat {
				r.device = 1
				r.inode = int64(1000 + len(b.files))
			}
			data := bytes.Clone(b.data[r.path])
			if r.kind == "content" {
				r.bytes = int64(len(data))
			}
			f := &syntheticInstalledFile{row: r, data: data}
			b.files = append(b.files, f)
			hook, fault := b.openHook, b.openFault
			b.mu.Unlock()
			if hook != nil {
				hook()
			}
			if fault != nil {
				return f, fault(p, f)
			}
			return f, nil
		},
		seal: func(_ context.Context, gid int64, data []byte) (installedHeldSource, error) {
			b.mu.Lock()
			b.seals++
			f := &syntheticInstalledFile{row: installedFile{path: "/var/run/aervium-schema-role/target-v1.json", kind: "content", device: 1, inode: 2000, uid: 0, gid: gid, mode: 0440, bytes: int64(len(data)), links: 1}, data: bytes.Clone(data)}
			b.files = append(b.files, f)
			hook, fault := b.sealHook, b.sealFault
			b.mu.Unlock()
			if hook != nil {
				hook()
			}
			if fault != nil {
				return f, fault(f)
			}
			return f, nil
		},
	}
}

func installedSourceFixture(t *testing.T) (*syntheticInstalledBackend, installedBundle, installedSeed, []byte, installedTarget) {
	t.Helper()
	base, bundle, _, target := installedTestChain(t)
	b := &syntheticInstalledBackend{data: map[string][]byte{}, root: localidentity.Credentials{Groups: []uint32{0}}}
	b.data["/usr/local/share/aervium-schema-role/launch-v1.json"] = base["bundle"]
	seedObj := installedTestMap(t, base["seed"])
	public := []string{
		"root:*:0:0:Root:/root:/bin/sh\ntoor:*:0:0:Alias:/root:\naervium:*:101:201:Writer:/var/empty:/usr/sbin/nologin\naervium_migrate:*:102:202:Migrator:/var/empty:/usr/sbin/nologin\npostgres:*:103:203:Postgres:/var/empty:/usr/sbin/nologin\n",
		"wheel:*:0:root\nwriter:*:201:\nmigrator:*:202:\npg:*:203:\noperators:*:301:aervium,aervium_migrate\nsockets:*:302:aervium,aervium_migrate,postgres\n",
		"passwd: files\ngroup: files\nhosts: files dns\n",
	}
	for i, path := range installedFilePaths {
		if i == 3 || i == 7 {
			continue
		}
		data := []byte("synthetic fixed source\n")
		if i >= 4 && i <= 6 {
			data = []byte(public[i-4])
		}
		b.data[path] = data
		row := installedPath(seedObj, "files", installedFileNames[i])
		row["bytes"] = len(data)
		row["sha256"] = installedHash(data)
	}
	seedWire := installedTestWire(t, seedObj)
	b.data["/usr/local/share/aervium-schema-role/seed-v1.json"] = seedWire
	seed, e := parseInstalledSeed(seedWire, installedHash(seedWire), bundle)
	if e != nil {
		t.Fatal(e)
	}
	// The real frozen worker has no synthetic SHA-256 preimage. Test only the
	// source-lifetime methods with explicitly substituted typed tool metadata;
	// the real constructor/parser remains unchanged and rejects this byte set.
	for i, tool := range bundle.tools {
		data := []byte("SYNTHETIC tool " + installedToolNames[i] + "\n")
		b.data[tool.path] = data
		bundle.tools[i].bytes = int64(len(data))
		bundle.tools[i].sha = installedHash(data)
	}
	m := installedTestMap(t, base["target"])
	m["seed_sha256"] = seed.digest
	wire := installedTestWire(t, m)
	target.seed = seed.digest
	target.digest = installedHash(wire)
	return b, bundle, seed, wire, target
}
func newSyntheticSourceLifetime(t *testing.T, b *syntheticInstalledBackend, bundle installedBundle, seed installedSeed) (*installedSources, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	s, e := registerInstalledSources(ctx, b.ops())
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	s.state.bundle = bundle
	s.state.seed = seed
	for i, path := range []string{"/usr/local/share/aervium-schema-role/launch-v1.json", "/usr/local/share/aervium-schema-role/seed-v1.json"} {
		sha := bundle.digest
		if i == 1 {
			sha = seed.digest
		}
		if _, e = s.state.open(installedSourcePolicy{row: installedFile{path: path, kind: "content", mode: 0444, links: 1, sha: sha}, cap: 16384}); e != nil {
			t.Fatal(e)
		}
	}
	for _, tool := range bundle.tools {
		if _, e = s.state.open(installedSourcePolicy{row: installedFile{path: tool.path, kind: "content", mode: 0555, bytes: tool.bytes, links: 1, sha: tool.sha}, cap: 33554432}); e != nil {
			t.Fatal(e)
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
			t.Fatal(e)
		}
	}
	if e = s.guard(); e != nil {
		t.Fatal(e)
	}
	return s, cancel
}
func installedRootsCount() int {
	installedSourceRoots.Lock()
	defer installedSourceRoots.Unlock()
	return len(installedSourceRoots.held)
}
func resetInstalledTestRoots(t *testing.T) {
	t.Helper()
	installedSourceRoots.Lock()
	defer installedSourceRoots.Unlock()
	for s := range installedSourceRoots.held {
		s.mu.Lock()
		closing := s.closing
		s.mu.Unlock()
		if !closing {
			t.Fatal("test attempted to discard active resource lifetime")
		}
		delete(installedSourceRoots.held, s)
	}
}

func TestInstalledSourcesAllFixedRecordsAndSeal(t *testing.T) {
	b, bundle, seed, wire, target := installedSourceFixture(t)
	s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
	defer cancel()
	if len(s.state.records) != 16 || installedRootsCount() != 1 {
		t.Fatal("sources not strongly held")
	}
	if e := s.seal(wire, target); e != nil {
		t.Fatal(e)
	}
	clear(wire)
	if e := s.guard(); e != nil {
		t.Fatal("sealed target aliases caller input", e)
	}
	for _, f := range b.files {
		if f.row.kind == "directory" || f.row.kind == "metadata" {
			if f.reads != 0 {
				t.Fatal("directory/password database was read")
			}
		}
		if f.maxRead > 65536 {
			t.Fatal("binary scratch cap enlarged")
		}
	}
	if b.seals != 1 || len(s.state.records) != 17 {
		t.Fatal("seal ownership absent")
	}
	if e := s.close(); e != nil || installedRootsCount() != 0 {
		t.Fatal("confirmed local cleanup not released")
	}
	if s.guard() == nil {
		t.Fatal("closed lifetime revived")
	}
	if e := s.close(); e != nil {
		t.Fatal(e)
	}
	for _, f := range b.files {
		if f.closes != 1 {
			t.Fatal("resource not closed exactly once")
		}
	}
}

func TestInstalledSourcesConstructorEntryAndSyntheticTools(t *testing.T) {
	b, bundle, seed, _, _ := installedSourceFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if s, e := newInstalledSources(ctx, bundle.digest, seed.digest, b.ops()); e == nil || s == nil || installedRootsCount() != 0 {
		t.Fatal("real constructor accepted synthetic installed tools")
	}
	for _, f := range b.files {
		if f.closes != 1 {
			t.Fatal("failed constructor leaked returned source")
		}
	}
	for _, pin := range []string{"", strings.Repeat("x", 64)} {
		if s, e := newInstalledSources(ctx, pin, seed.digest, b.ops()); e == nil || s != nil {
			t.Fatal("missing authority accepted")
		}
	}
	for _, c := range []context.Context{nil, context.Background()} {
		if s, e := newInstalledSources(c, bundle.digest, seed.digest, b.ops()); e == nil || s != nil {
			t.Fatal("unbounded acquisition accepted")
		}
	}
}

func TestInstalledRootCredentialProfile(t *testing.T) {
	good := localidentity.Credentials{Groups: []uint32{0}}
	if !installedRootProfile(good) {
		t.Fatal("distinct root profile rejected")
	}
	for _, key := range []string{"real-uid", "effective-uid", "saved-uid", "real-gid", "effective-gid", "saved-gid", "taint", "empty-groups", "extra-group", "duplicate-group"} {
		t.Run(key, func(t *testing.T) {
			v := good
			v.Groups = slices.Clone(good.Groups)
			switch key {
			case "real-uid":
				v.RealUID = 1
			case "effective-uid":
				v.EffectiveUID = 1
			case "saved-uid":
				v.SavedUID = 1
			case "real-gid":
				v.RealGID = 1
			case "effective-gid":
				v.EffectiveGID = 1
			case "saved-gid":
				v.SavedGID = 1
			case "taint":
				v.Tainted = true
			case "empty-groups":
				v.Groups = nil
			case "extra-group":
				v.Groups = []uint32{0, 301}
			case "duplicate-group":
				v.Groups = []uint32{0, 0}
			}
			if installedRootProfile(v) {
				t.Fatal("invalid root credentials accepted")
			}
		})
	}
}

func TestInstalledSourcesGuardFaultMatrix(t *testing.T) {
	for index := 0; index < 16; index++ {
		for _, fault := range []string{"device", "inode", "uid", "gid", "mode", "flags", "bytes", "links", "content", "observe-error", "read-error"} {
			if index == 10 || index == 14 {
				if fault == "content" || fault == "read-error" || fault == "bytes" || fault == "links" {
					continue
				}
			}
			t.Run(fmt.Sprintf("source-%02d/%s", index, fault), func(t *testing.T) {
				b, bundle, seed, _, _ := installedSourceFixture(t)
				s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
				defer cancel()
				f := b.files[index]
				f.mu.Lock()
				original := f.row
				data := bytes.Clone(f.data)
				switch fault {
				case "device":
					f.row.device++
				case "inode":
					f.row.inode++
				case "uid":
					f.row.uid++
				case "gid":
					f.row.gid++
				case "mode":
					f.row.mode ^= 1
				case "flags":
					f.row.flags = 1
				case "bytes":
					f.row.bytes++
				case "links":
					f.row.links++
				case "content":
					f.data[len(f.data)-1] ^= 1
				case "observe-error":
					f.observeErr = errors.New("private-source-canary")
				case "read-error":
					f.readErr = errors.New("private-read-canary")
				}
				f.mu.Unlock()
				if e := s.guard(); e == nil || strings.Contains(e.Error(), "canary") {
					t.Fatal("source fault accepted/leaked")
				}
				f.mu.Lock()
				f.row = original
				f.data = data
				f.observeErr = nil
				f.readErr = nil
				f.mu.Unlock()
				if s.guard() == nil {
					t.Fatal("restoration revived failed source lifetime")
				}
				if e := s.close(); e != nil {
					t.Fatal(e)
				}
				if installedRootsCount() != 0 {
					t.Fatal("confirmed local resources retained unnecessarily")
				}
			})
		}
	}
}

func TestInstalledSourcesSealFailureAndNoRetry(t *testing.T) {
	for _, fault := range []string{"wrong-target", "partial-create", "wrong-content", "wrong-mode", "close-uncertain"} {
		t.Run(fault, func(t *testing.T) {
			b, bundle, seed, wire, target := installedSourceFixture(t)
			s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
			defer cancel()
			b.sealFault = func(f *syntheticInstalledFile) error {
				switch fault {
				case "partial-create":
					return errInstalled
				case "wrong-content":
					f.data[len(f.data)-1] ^= 1
				case "wrong-mode":
					f.row.mode = 0644
				case "close-uncertain":
					f.closeErr = errCleanup
					return errInstalled
				}
				return nil
			}
			if fault == "wrong-target" {
				target.server.pid++
			}
			if s.seal(wire, target) == nil {
				t.Fatal("failed seal accepted")
			}
			count := b.seals
			if s.seal(wire, target) == nil || b.seals != count {
				t.Fatal("failed seal retried")
			}
			e := s.close()
			if fault == "close-uncertain" {
				if e != errCleanup || installedRootsCount() != 1 {
					t.Fatal("uncertain close discarded")
				}
				if s.close() != errCleanup {
					t.Fatal("late close revived")
				}
				resetInstalledTestRoots(t)
			} else if e != nil || installedRootsCount() != 0 {
				t.Fatal("confirmed close did not release local sources")
			}
			for _, f := range b.files {
				if f.closes != 1 {
					t.Fatal("close did not attempt each resource exactly once")
				}
			}
		})
	}
	// A second seal also rejects after successful first seal and is terminal.
	b, bundle, seed, wire, target := installedSourceFixture(t)
	s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
	defer cancel()
	if s.seal(wire, target) != nil || s.seal(wire, target) == nil || b.seals != 1 || s.guard() == nil {
		t.Fatal("sealed namespace reused")
	}
	_ = s.close()
}

func TestInstalledSourcesBlockedReadCancellationAndGC(t *testing.T) {
	b, bundle, seed, _, _ := installedSourceFixture(t)
	s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
	f := b.files[7]
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.mu.Lock()
	f.readHook = func() { once.Do(func() { close(entered) }); <-release }
	f.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- s.guard() }()
	<-entered
	cancel()
	closed := make(chan error, 1)
	go func() { closed <- s.close() }()
	runtime.GC()
	if installedRootsCount() != 1 {
		t.Fatal("blocked method lost strong root")
	}
	select {
	case <-closed:
		t.Fatal("cancel fabricated reader join")
	default:
	}
	close(release)
	if e := <-done; e == nil {
		t.Fatal("late read revived cancellation")
	}
	if e := <-closed; e != nil || installedRootsCount() != 0 {
		t.Fatal("confirmed read/descriptor joins not released")
	}
}

func TestInstalledSourcesConcurrentGuardAndCloseFaultRetention(t *testing.T) {
	b, bundle, seed, _, _ := installedSourceFixture(t)
	s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
	defer cancel()
	f := b.files[0]
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.mu.Lock()
	f.readHook = func() { once.Do(func() { close(entered) }); <-release }
	f.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- s.guard() }()
	<-entered
	if s.guard() == nil {
		t.Fatal("concurrent source operation accepted")
	}
	close(release)
	if <-done == nil {
		t.Fatal("concurrent failure revived original")
	}
	f.mu.Lock()
	f.closeErr = errCleanup
	f.mu.Unlock()
	if s.close() != errCleanup || installedRootsCount() != 1 {
		t.Fatal("uncertain close released roots")
	}
	f.mu.Lock()
	f.closeErr = nil
	f.mu.Unlock()
	if s.close() != errCleanup || f.closes != 1 {
		t.Fatal("late nil retried/revived close")
	}
	resetInstalledTestRoots(t)
}

func TestInstalledSourcesPendingAcquisitionAndSealJoins(t *testing.T) {
	for _, stage := range []string{"open", "seal"} {
		t.Run(stage, func(t *testing.T) {
			b, bundle, seed, wire, target := installedSourceFixture(t)
			s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
			entered, release := make(chan struct{}), make(chan struct{})
			hook := func() { close(entered); <-release }
			done := make(chan error, 1)
			if stage == "seal" {
				b.sealHook = hook
				go func() { done <- s.seal(wire, target) }()
			} else {
				b.openHook = hook
				go func() {
					s.state.opMu.Lock()
					_, e := s.state.open(s.state.records[0].policy)
					s.state.opMu.Unlock()
					done <- e
				}()
			}
			<-entered
			cancel()
			closed := make(chan error, 1)
			go func() { closed <- s.close() }()
			runtime.GC()
			select {
			case <-closed:
				t.Fatal("pending acquisition/seal ownership discarded")
			default:
			}
			if installedRootsCount() != 1 {
				t.Fatal("pending operation not rooted")
			}
			close(release)
			if <-done == nil {
				t.Fatal("late acquisition revived cancellation")
			}
			if <-closed != nil {
				t.Fatal("synthetic confirmed local close failed")
			}
			for _, f := range b.files {
				if f.closes != 1 {
					t.Fatal("returned partial ownership not closed")
				}
			}
		})
	}
}

func TestInstalledSourcesScratchAndCapPlusOne(t *testing.T) {
	b, bundle, seed, _, _ := installedSourceFixture(t)
	s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
	defer cancel()
	f := b.files[2]
	data := bytes.Repeat([]byte{'x'}, 131072)
	f.mu.Lock()
	f.data = data
	f.row.bytes = int64(len(data))
	f.mu.Unlock()
	s.state.records[2].before = f.row
	s.state.records[2].policy.row.bytes = int64(len(data))
	s.state.records[2].policy.row.sha = installedHash(data)
	if _, e := s.state.read(s.state.records[2], false); e != nil || f.maxRead != 65536 {
		t.Fatal("streamed scratch bound failed", e)
	}
	s.state.records[2].policy.cap = int64(len(data))
	f.mu.Lock()
	f.data = append(f.data, 'x')
	f.mu.Unlock()
	if _, e := s.state.read(s.state.records[2], false); e == nil {
		t.Fatal("cap-plus-one accepted")
	}
	_ = s.close()
}

func TestInstalledSourcesCopiesShareCloseAndTerminalFailure(t *testing.T) {
	b, bundle, seed, _, _ := installedSourceFixture(t)
	s, cancel := newSyntheticSourceLifetime(t, b, bundle, seed)
	defer cancel()
	copyOwner := *s
	if copyOwner.state != s.state || copyOwner.guard() != nil {
		t.Fatal("value copy lost shared lifetime")
	}
	b.files[0].mu.Lock()
	b.files[0].closeErr = errCleanup
	b.files[0].mu.Unlock()
	if copyOwner.close() != errCleanup || s.close() != errCleanup || s.guard() == nil || copyOwner.guard() == nil {
		t.Fatal("copy revived close/failure")
	}
	for _, f := range b.files {
		if f.closes != 1 {
			t.Fatal("copy duplicated resource close")
		}
	}
	resetInstalledTestRoots(t)
}
