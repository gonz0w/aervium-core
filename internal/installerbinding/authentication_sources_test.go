// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

type authenticationTestSource struct {
	mu                   sync.Mutex
	data                 []byte
	value                authenticationSourceObservation
	observeErr, closeErr error
	read                 func([]byte, int64) (int, error)
	closing              func()
	reads, closes        atomic.Int32
}

func (f *authenticationTestSource) observe() (authenticationSourceObservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.value, f.observeErr
}
func (f *authenticationTestSource) readAt(b []byte, offset int64) (int, error) {
	f.reads.Add(1)
	f.mu.Lock()
	hook := f.read
	data := slices.Clone(f.data)
	f.mu.Unlock()
	if hook != nil {
		return hook(b, offset)
	}
	return bytes.NewReader(data).ReadAt(b, offset)
}
func (f *authenticationTestSource) close() error {
	f.closes.Add(1)
	if f.closing != nil {
		f.closing()
	}
	return f.closeErr
}

type authenticationAcquisitionFixture struct {
	p       *Plan
	e       Provenance
	files   [2]*authenticationTestSource
	creds   localidentity.Credentials
	rootErr error
	opens   atomic.Int32
}

func acquisitionFixture(t *testing.T) *authenticationAcquisitionFixture {
	t.Helper()
	b, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := durableconfig.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := p.Route()
	node := func(kind Kind, inode uint64, mode uint16, gid uint32) Node {
		return Node{Device: 3, Inode: inode, UID: 770, GID: gid, Mode: mode, Kind: kind, Links: 1}
	}
	e := Provenance{SocketDirectory: node(Directory, 10, 0750, 20004), Socket: node(Socket, 11, 0770, 20004),
		DataDirectory: node(Directory, 20, 0700, 770), Postmaster: Process{PID: 49152, UID: 770, GID: 770, Start: 77}, SystemIdentifier: 88776655,
		HBA: Source{Node: node(Regular, 21, 0600, 770), Line: 1, Record: r.HBARule}, Ident: Source{Node: node(Regular, 22, 0600, 770), Line: 1, Record: r.IdentRule}}
	e.HBA.SHA256 = sha256.Sum256([]byte(r.HBARule))
	e.Ident.SHA256 = sha256.Sum256([]byte(r.IdentRule))
	f := &authenticationAcquisitionFixture{p: p, e: e, creds: localidentity.Credentials{Groups: []uint32{0, 6}}}
	f.files[0] = &authenticationTestSource{data: []byte(r.HBARule), value: authenticationSourceObservation{directory: e.DataDirectory, file: e.HBA.Node, bytes: int64(len(r.HBARule))}}
	f.files[1] = &authenticationTestSource{data: []byte(r.IdentRule), value: authenticationSourceObservation{directory: e.DataDirectory, file: e.Ident.Node, bytes: int64(len(r.IdentRule))}}
	return f
}
func (f *authenticationAcquisitionFixture) ops() authenticationSourceOps {
	selected := *f.p
	return authenticationSourceOps{root: func() (localidentity.Credentials, error) {
		c := f.creds
		c.Groups = slices.Clone(c.Groups)
		return c, f.rootErr
	}, open: func(_ context.Context, p *Plan, e Provenance, i int) (authenticationHeldSource, error) {
		f.opens.Add(1)
		if *p != selected || e != f.e || i < 0 || i > 1 {
			return nil, ErrBinding
		}
		return f.files[i], nil
	}}
}
func acquisitionContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func acquireFixture(t *testing.T, f *authenticationAcquisitionFixture) *authenticationSources {
	t.Helper()
	h, err := f.p.acquireAuthenticationSources(acquisitionContext(t), f.e, f.ops())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := h.close(); e != nil {
			t.Error(e)
		}
	})
	return h
}
func sourceRooted(s *authenticationSourceState) bool {
	authenticationSourceRoots.Lock()
	defer authenticationSourceRoots.Unlock()
	_, ok := authenticationSourceRoots.held[s]
	return ok
}
func waitAcquisition(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(2 * time.Second):
		t.Fatal("synthetic acquisition barrier timed out")
	}
}

func TestAuthenticationAcquisitionReadsAndRetainsFixedSources(t *testing.T) {
	f := acquisitionFixture(t)
	h := acquireFixture(t, f)
	copy := *h
	if f.opens.Load() != 2 || !sourceRooted(h.state) || copy.check() != nil {
		t.Fatal("private fixed sources not retained/checked")
	}
	if fmt.Sprint(h) != "[installer authentication sources redacted]" || strings.Contains(fmt.Sprintf("%#v", copy), "aervium-pg") {
		t.Fatal("source formatting disclosed paths")
	}
	if h.close() != nil || copy.close() != nil || h.close() != nil || sourceRooted(h.state) {
		t.Fatal("repeated close did not join stopped hook and remove root")
	}
	if copy.check() != ErrBinding || f.files[0].closes.Load() != 1 || f.files[1].closes.Load() != 1 {
		t.Fatal("copy revived or original release repeated")
	}
	select {
	case <-h.state.hookDone:
	default:
		t.Fatal("close left cancellation hook unjoined")
	}
}
func TestAuthenticationAcquisitionRejectsBeforeOpening(t *testing.T) {
	for _, which := range []string{"nil-context", "unbounded-context", "canceled-context", "nil-plan", "zero-plan", "provenance", "missing-root", "missing-open", "root-error", "root-uid", "root-gid", "tainted", "groups"} {
		t.Run(which, func(t *testing.T) {
			f := acquisitionFixture(t)
			p := f.p
			e := f.e
			ops := f.ops()
			ctx := acquisitionContext(t)
			switch which {
			case "nil-context":
				ctx = nil
			case "unbounded-context":
				ctx = context.Background()
			case "canceled-context":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			case "nil-plan":
				p = nil
			case "zero-plan":
				p = &Plan{}
			case "provenance":
				e.HBA.Node = e.Ident.Node
			case "missing-root":
				ops.root = nil
			case "missing-open":
				ops.open = nil
			case "root-error":
				f.rootErr = io.ErrUnexpectedEOF
			case "root-uid":
				f.creds.SavedUID = 1
			case "root-gid":
				f.creds.SavedGID = 1
			case "tainted":
				f.creds.Tainted = true
			case "groups":
				f.creds.Groups = []uint32{0, 6, 6}
			}
			if h, err := p.acquireAuthenticationSources(ctx, e, ops); h != nil || err != ErrBinding || f.opens.Load() != 0 {
				t.Fatal("invalid admission opened sources")
			}
		})
	}
}
func TestAuthenticationAcquisitionSourceAndCredentialDriftIsTerminal(t *testing.T) {
	for _, which := range []string{"directory-inode", "directory-owner", "file-alias", "file-mode", "source-size", "source-guard", "same-inode-content", "first-changes-during-second-read", "later-root-uid", "later-root-gid", "later-taint", "later-groups", "later-root-error"} {
		t.Run(which, func(t *testing.T) {
			f := acquisitionFixture(t)
			h := acquireFixture(t, f)
			switch which {
			case "directory-inode":
				f.files[0].value.directory.Inode++
			case "directory-owner":
				f.files[0].value.directory.UID = 0
			case "file-alias":
				f.files[0].value.file = f.e.Ident.Node
			case "file-mode":
				f.files[0].value.file.Mode = 0644
			case "source-size":
				f.files[0].value.bytes++
			case "source-guard":
				f.files[0].observeErr = ErrBinding
			case "same-inode-content":
				f.files[0].data[0] = 'L'
			case "first-changes-during-second-read":
				f.files[1].read = func(b []byte, o int64) (int, error) {
					f.files[0].observeErr = ErrBinding
					return bytes.NewReader(f.files[1].data).ReadAt(b, o)
				}
			case "later-root-uid":
				f.creds.EffectiveUID = 1
			case "later-root-gid":
				f.creds.RealGID = 1
			case "later-taint":
				f.creds.Tainted = true
			case "later-groups":
				f.creds.Groups = []uint32{0, 7}
			case "later-root-error":
				f.rootErr = ErrBinding
			}
			if h.check() != ErrBinding {
				t.Fatal("changed held source/credential admitted")
			}
			f.creds = localidentity.Credentials{Groups: []uint32{0, 6}}
			f.rootErr = nil
			f.files[0].observeErr = nil
			if h.check() != ErrBinding || sourceRooted(h.state) {
				t.Fatal("terminal copy revived or joined root retained")
			}
		})
	}
}
func TestAuthenticationAcquisitionBoundedReadRefusals(t *testing.T) {
	for _, which := range []string{"zero-progress", "negative-count", "large-count", "read-error", "short-eof", "trailing-byte", "size-zero", "size-cap-plus-one"} {
		t.Run(which, func(t *testing.T) {
			f := acquisitionFixture(t)
			a := f.files[0]
			switch which {
			case "zero-progress":
				a.read = func([]byte, int64) (int, error) { return 0, nil }
			case "negative-count":
				a.read = func([]byte, int64) (int, error) { return -1, nil }
			case "large-count":
				a.read = func(b []byte, _ int64) (int, error) { return len(b) + 1, nil }
			case "read-error":
				a.read = func([]byte, int64) (int, error) { return 1, io.ErrUnexpectedEOF }
			case "short-eof":
				a.read = func([]byte, int64) (int, error) { return 0, io.EOF }
			case "trailing-byte":
				a.data = append(a.data, 'x')
			case "size-zero":
				a.value.bytes = 0
			case "size-cap-plus-one":
				a.value.bytes = MaxAuthenticationBytes + 1
			}
			if h, err := f.p.acquireAuthenticationSources(acquisitionContext(t), f.e, f.ops()); h != nil || err != ErrBinding {
				t.Fatal("malformed native read admitted")
			}
			if a.closes.Load() != 1 || f.files[1].closes.Load() != 1 {
				t.Fatal("failed construction leaked retained sources")
			}
		})
	}
	f := acquisitionFixture(t)
	a := f.files[0]
	raw := slices.Clone(a.data)
	a.read = func(b []byte, o int64) (int, error) {
		if o >= int64(len(raw)) {
			return 0, io.EOF
		}
		n := copy(b[:min(3, len(b))], raw[o:])
		return n, nil
	}
	h := acquireFixture(t, f)
	if h.check() != nil {
		t.Fatal("valid bounded short reads refused")
	}
	f2 := acquisitionFixture(t)
	a = f2.files[0]
	padding := MaxAuthenticationBytes - len(a.data) - 2
	a.data = append(a.data, []byte("#"+strings.Repeat("x", padding)+"\n")...)
	a.value.bytes = int64(len(a.data))
	f2.e.HBA.SHA256 = sha256.Sum256(a.data)
	h2 := acquireFixture(t, f2)
	if h2.check() != nil || len(a.data) != MaxAuthenticationBytes {
		t.Fatal("inclusive complete-byte bound refused")
	}
}
func TestAuthenticationAcquisitionPartialOpenAndCleanupUncertainty(t *testing.T) {
	for _, which := range []string{"first-partial", "second-partial", "nil-source", "uncertain-close"} {
		t.Run(which, func(t *testing.T) {
			f := acquisitionFixture(t)
			ops := f.ops()
			base := ops.open
			var retained *authenticationSourceState
			ops.open = func(ctx context.Context, p *Plan, e Provenance, i int) (authenticationHeldSource, error) {
				v, err := base(ctx, p, e, i)
				authenticationSourceRoots.Lock()
				for s := range authenticationSourceRoots.held {
					if *s.plan == *f.p {
						retained = s
					}
				}
				authenticationSourceRoots.Unlock()
				if i == 0 && which == "first-partial" || i == 1 && which != "first-partial" {
					if which == "nil-source" {
						return nil, ErrBinding
					}
					return v, io.ErrUnexpectedEOF
				}
				return v, err
			}
			want := ErrBinding
			if which == "uncertain-close" {
				f.files[0].closeErr = errors.New("PRIVATE-PATH")
				want = errAuthenticationCleanup
			}
			if h, err := f.p.acquireAuthenticationSources(acquisitionContext(t), f.e, ops); h != nil || err != want {
				t.Fatal("partial construction outcome wrong")
			}
			if retained == nil || sourceRooted(retained) != (which == "uncertain-close") {
				t.Fatal("cleanup uncertainty/root lost")
			}
			if which == "uncertain-close" {
				// Only synthetic resources exist in this test process. Production
				// has no reset path for sticky uncertainty or retained roots.
				t.Cleanup(func() {
					authenticationSourceRoots.Lock()
					delete(authenticationSourceRoots.held, retained)
					authenticationSourceRoots.uncertain = false
					authenticationSourceRoots.Unlock()
				})
				next := acquisitionFixture(t)
				if other, e := next.p.acquireAuthenticationSources(acquisitionContext(t), next.e, next.ops()); other != nil || e != errAuthenticationCleanup || next.opens.Load() != 0 {
					t.Fatal("uncertain cleanup permitted another acquisition")
				}
			}
			select {
			case <-retained.hookDone:
			default:
				t.Fatal("failed constructor left live cancellation hook")
			}
			before := f.files[0].closes.Load()
			if (&authenticationSources{state: retained}).close() != map[bool]error{true: errAuthenticationCleanup, false: nil}[which == "uncertain-close"] || f.files[0].closes.Load() != before {
				t.Fatal("uncertain original release retried")
			}
		})
	}
}

func TestAuthenticationAcquisitionCancelJoinsLatePartialOpen(t *testing.T) {
	f := acquisitionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	ops := f.ops()
	base := ops.open
	ops.open = func(c context.Context, p *Plan, e Provenance, i int) (authenticationHeldSource, error) {
		if i == 0 {
			close(entered)
			<-release
		}
		return base(c, p, e, i)
	}
	result := make(chan error, 1)
	go func() {
		h, e := f.p.acquireAuthenticationSources(ctx, f.e, ops)
		if h != nil {
			result <- errors.New("late handle escaped")
			return
		}
		result <- e
	}()
	waitAcquisition(t, entered)
	cancel()
	if f.files[0].closes.Load() != 0 {
		t.Fatal("open resources released before callback returned")
	}
	select {
	case <-result:
		t.Fatal("pending native opener claimed completion")
	default:
	}
	close(release)
	select {
	case e := <-result:
		if e != ErrBinding {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late partial open was not joined")
	}
	if f.opens.Load() != 1 || f.files[0].closes.Load() != 1 || f.files[1].closes.Load() != 0 {
		t.Fatal("late original resource release/retry wrong")
	}
}

func TestAuthenticationAcquisitionCredentialChangeDuringOpenRefuses(t *testing.T) {
	f := acquisitionFixture(t)
	ops := f.ops()
	base := ops.open
	ops.open = func(c context.Context, p *Plan, e Provenance, i int) (authenticationHeldSource, error) {
		v, err := base(c, p, e, i)
		f.creds.Groups = []uint32{0, 7}
		return v, err
	}
	if h, err := f.p.acquireAuthenticationSources(acquisitionContext(t), f.e, ops); h != nil || err != ErrBinding {
		t.Fatal("credential changes during source acquisition admitted")
	}
	if f.opens.Load() != 1 || f.files[0].closes.Load() != 1 || f.files[1].closes.Load() != 0 {
		t.Fatal("changed-root construction did not clean up")
	}
}
func TestAuthenticationAcquisitionCancelJoinsBlockedReadBeforeRelease(t *testing.T) {
	f := acquisitionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h, err := f.p.acquireAuthenticationSources(ctx, f.e, f.ops())
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.files[0].read = func(b []byte, o int64) (int, error) {
		once.Do(func() { close(entered) })
		<-release
		return bytes.NewReader(f.files[0].data).ReadAt(b, o)
	}
	checked := make(chan error, 1)
	go func() { checked <- h.check() }()
	waitAcquisition(t, entered)
	if h.check() != ErrBinding {
		t.Fatal("overlapping operation queued")
	}
	cancel()
	if h.state.live() {
		t.Fatal("canceled operation stayed live")
	}
	closed := make(chan struct{})
	go func() { _ = h.close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("close returned while original read pending")
	default:
	}
	if f.files[0].closes.Load() != 0 || f.files[1].closes.Load() != 0 || !sourceRooted(h.state) {
		t.Fatal("pending read released/lost resources")
	}
	close(release)
	if <-checked != ErrBinding {
		t.Fatal("late canceled read admitted")
	}
	waitAcquisition(t, closed)
	if sourceRooted(h.state) || f.files[0].closes.Load() != 1 || f.files[1].closes.Load() != 1 {
		t.Fatal("read was not joined before original releases")
	}
}
func TestAuthenticationAcquisitionConcurrentRepeatedCloseJoins(t *testing.T) {
	f := acquisitionFixture(t)
	h := acquireFixture(t, f)
	entered, release := make(chan struct{}), make(chan struct{})
	f.files[1].closing = func() { close(entered); <-release }
	results := make(chan error, 4)
	go func() { results <- h.close() }()
	waitAcquisition(t, entered)
	for range 3 {
		copy := *h
		go func() { results <- copy.close() }()
	}
	if h.check() != ErrBinding || !sourceRooted(h.state) {
		t.Fatal("pending close admitted use or lost root")
	}
	close(release)
	for range 4 {
		select {
		case e := <-results:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("repeated close/hook join deadlocked")
		}
	}
	if h.close() != nil || f.files[0].closes.Load() != 1 || f.files[1].closes.Load() != 1 {
		t.Fatal("original releases repeated")
	}
}

func TestAuthenticationAcquisitionIdleCancellationCleansWithoutCaller(t *testing.T) {
	f := acquisitionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h, err := f.p.acquireAuthenticationSources(ctx, f.e, f.ops())
	if err != nil {
		t.Fatal(err)
	}
	s := h.state
	// No further holder method drives cleanup; the original context hook must.
	cancel()
	waitAcquisition(t, s.hookDone)
	if sourceRooted(s) || f.files[0].closes.Load() != 1 || f.files[1].closes.Load() != 1 {
		t.Fatal("idle cancellation required another caller to clean up")
	}
	if (&authenticationSources{state: s}).close() != nil {
		t.Fatal("joined context hook could not be closed again")
	}
}

func TestAuthenticationAcquisitionOwnsOriginalPlanSelection(t *testing.T) {
	for _, cut := range []string{"during-open", "after-acquisition"} {
		t.Run(cut, func(t *testing.T) {
			f := acquisitionFixture(t)
			b, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
			if err != nil {
				t.Fatal(err)
			}
			if cut == "during-open" {
				b = bytes.ReplaceAll(b, []byte("/var/db/aervium-pg"), []byte("/var/db/replacement-pg"))
			} else {
				b = bytes.ReplaceAll(b, []byte("aervium_lab"), []byte("replacement_db"))
			}
			c, err := durableconfig.Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			replacement, err := New(c, nil)
			if err != nil {
				t.Fatal(err)
			}
			original, _ := f.p.Route()
			var routes []Route
			ops := f.ops()
			ops.open = func(_ context.Context, p *Plan, _ Provenance, i int) (authenticationHeldSource, error) {
				r, e := p.Route()
				if e != nil {
					return nil, e
				}
				routes = append(routes, r)
				if cut == "during-open" && i == 0 {
					*f.p = *replacement
				}
				return f.files[i], nil
			}
			h, err := f.p.acquireAuthenticationSources(acquisitionContext(t), f.e, ops)
			if err != nil {
				t.Fatal(err)
			}
			defer h.close()
			if cut == "after-acquisition" {
				*f.p = *replacement
			}
			if len(routes) != 2 || routes[0] != original || routes[1] != original {
				t.Error("caller replaced original selection between source opens")
			}
			if h.check() != nil {
				t.Error("caller replacement changed retained original source checks")
			}
		})
	}
}
