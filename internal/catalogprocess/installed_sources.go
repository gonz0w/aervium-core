// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Private providers are scheduling seams, never native authority. The concrete
// FreeBSD provider supplies actual held descriptor/ACL/edge observations; host
// tests substitute these explicitly. Neither composition is an installed entry.
type installedSourcePolicy struct {
	row        installedFile
	cap        int64
	pinnedStat bool
}
type installedHeldSource interface {
	observe() (installedFile, error)
	readAt([]byte, int64) (int, error)
	close() error
}
type installedSourceOps struct {
	open func(context.Context, installedSourcePolicy) (installedHeldSource, error)
	root func() (localidentity.Credentials, error)
	seal func(context.Context, int64, []byte) (installedHeldSource, error)
}
type installedSourceRecord struct {
	held   installedHeldSource
	policy installedSourcePolicy
	before installedFile
	closed bool
}
type installedSources struct{ state *installedSourceState }

type installedSourceState struct {
	mu, opMu                sync.Mutex
	ctx                     context.Context
	cancel                  context.CancelFunc
	ops                     installedSourceOps
	records                 []*installedSourceRecord
	bundle                  installedBundle
	seed                    installedSeed
	failed, closing, sealed bool
	full                    bool
	wallDone                chan struct{}
	stopWall                func() bool
	closeOnce               sync.Once
	closeErr                error
}

var installedSourceRoots = struct {
	sync.Mutex
	held map[*installedSourceState]struct{}
}{held: make(map[*installedSourceState]struct{})}

func (*installedSources) String() string         { return "[installed source lifetime redacted]" }
func (s *installedSources) GoString() string     { return s.String() }
func (installedSourcePolicy) String() string     { return "[installed source policy redacted]" }
func (v installedSourcePolicy) GoString() string { return v.String() }

func installedRootProfile(c localidentity.Credentials) bool {
	return !c.Tainted && c.RealUID == 0 && c.EffectiveUID == 0 && c.SavedUID == 0 && c.RealGID == 0 && c.EffectiveGID == 0 && c.SavedGID == 0 && len(c.Groups) == 1 && c.Groups[0] == 0
}
func (s *installedSourceState) fail() { s.mu.Lock(); s.failed = true; s.mu.Unlock(); s.cancel() }
func (s *installedSourceState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && !s.closing && liveContext(s.ctx)
}
func (s *installedSourceState) rootGuard() bool {
	if !s.live() {
		return false
	}
	c, e := s.ops.root()
	return e == nil && installedRootProfile(c) && s.live()
}

func newInstalledSources(ctx context.Context, bundlePin, seedPin string, ops installedSourceOps) (*installedSources, error) {
	return newInstalledSourcesProfile(ctx, bundlePin, seedPin, ops, false)
}
func newInstalledSourcesProfile(ctx context.Context, bundlePin, seedPin string, ops installedSourceOps, full bool) (*installedSources, error) {
	if !fixedHex(bundlePin, 64) || !fixedHex(seedPin, 64) {
		return nil, errInstalled
	}
	s, e := registerInstalledSources(ctx, ops)
	if e != nil {
		return nil, e
	}
	s.state.full = full
	s.state.opMu.Lock()
	e = s.state.acquire(bundlePin, seedPin)
	s.state.opMu.Unlock()
	if e != nil {
		s.state.fail()
		_ = s.close()
		return s, errInstalled
	}
	return s, nil
}

// Register before any resource acquisition; only newInstalledSources calls this
// in implementation. Tests use it to exercise synthetic lifetimes without
// committing/constructing a fake preimage of the frozen worker's real digest.
func registerInstalledSources(ctx context.Context, ops installedSourceOps) (*installedSources, error) {
	if !liveContext(ctx) || ops.open == nil || ops.root == nil || ops.seal == nil {
		return nil, errInstalled
	}
	d, _ := ctx.Deadline()
	if time.Until(d) > 30*time.Second {
		return nil, errInstalled
	}
	work, cancel := context.WithCancel(ctx)
	s := &installedSourceState{ctx: work, cancel: cancel, ops: ops, wallDone: make(chan struct{})}
	installedSourceRoots.Lock()
	if len(installedSourceRoots.held) != 0 {
		installedSourceRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	installedSourceRoots.held[s] = struct{}{}
	installedSourceRoots.Unlock()
	s.stopWall = context.AfterFunc(work, func() { defer close(s.wallDone); s.fail() })
	return &installedSources{state: s}, nil
}
func (s *installedSourceState) acquire(bundlePin, seedPin string) error {
	if !s.rootGuard() {
		return errInstalled
	}
	var data [2][]byte
	paths := [2]string{childBundlePath, childSeedPath}
	if s.full {
		paths = [2]string{fullChildBundlePath, fullChildSeedPath}
	}
	for i, p := range paths {
		pin := bundlePin
		if i == 1 {
			pin = seedPin
		}
		r, e := s.open(installedSourcePolicy{row: installedFile{path: p, kind: "content", uid: 0, gid: 0, mode: 0444, links: 1, sha: pin}, cap: 16384})
		if e != nil {
			return errInstalled
		}
		data[i], e = s.read(r, true)
		if e != nil {
			return errInstalled
		}
	}
	var e error
	if s.full {
		s.bundle, e = parseFullInstalledBundle(data[0], bundlePin)
	} else {
		s.bundle, e = parseInstalledBundle(data[0], bundlePin)
	}
	if e != nil {
		return errInstalled
	}
	s.seed, e = parseInstalledSeed(data[1], seedPin, s.bundle)
	if e != nil {
		return errInstalled
	}
	for _, tool := range s.bundle.tools {
		if _, e = s.open(installedSourcePolicy{row: installedFile{path: tool.path, kind: "content", uid: 0, gid: 0, mode: 0555, bytes: tool.bytes, links: 1, sha: tool.sha}, cap: 33554432}); e != nil {
			return errInstalled
		}
	}
	for i, row := range s.seed.files {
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
		if _, e = s.open(installedSourcePolicy{row: row, cap: cap, pinnedStat: true}); e != nil {
			return errInstalled
		}
	}
	return s.guardLocked()
}
func (s *installedSourceState) open(p installedSourcePolicy) (*installedSourceRecord, error) {
	if !s.rootGuard() || len(s.records) >= 17 {
		return nil, errInstalled
	}
	h, e := s.ops.open(s.ctx, p)
	// Returned ownership is registered even when acquisition reports failure.
	if h == nil {
		return nil, errInstalled
	}
	r := &installedSourceRecord{held: h, policy: p}
	s.records = append(s.records, r)
	if e != nil || !s.live() {
		return nil, errInstalled
	}
	before, e := h.observe()
	if e != nil || !installedSourceMatches(before, p) {
		return nil, errInstalled
	}
	r.before = before
	if _, e = s.read(r, false); e != nil {
		return nil, errInstalled
	}
	return r, nil
}
func installedSourceMatches(v installedFile, p installedSourcePolicy) bool {
	w := p.row
	if v.path != w.path || v.kind != w.kind || v.uid != w.uid || v.gid != w.gid || v.mode != w.mode || v.flags != 0 || v.device < 0 || v.inode < 1 || v.sha != "" {
		return false
	}
	if v.kind == "directory" {
		if v.bytes != 0 || v.links != 0 {
			return false
		}
	} else if v.links != 1 || v.bytes < 1 || v.bytes > p.cap || w.bytes != 0 && v.bytes != w.bytes {
		return false
	}
	return !p.pinnedStat || v.device == w.device && v.inode == w.inode
}
func (s *installedSourceState) read(r *installedSourceRecord, keep bool) ([]byte, error) {
	return readInstalledRecord(s.live, r, keep, false)
}

// observeOnly is restricted to provisional child bundle/seed/target reads.
// Their observed hashes are never reviewed expectations; authenticated root
// target binding and held source continuity remain independent obligations.
func readInstalledRecord(live func() bool, r *installedSourceRecord, keep, observeOnly bool) ([]byte, error) {
	if !live() || r.closed || observeOnly && (!keep || r.policy.row.sha != "" || (r.policy.row.path != childBundlePath && r.policy.row.path != childSeedPath && r.policy.row.path != childTargetPath)) {
		return nil, errInstalled
	}
	v, e := r.held.observe()
	if e != nil || v != r.before || !installedSourceMatches(v, r.policy) {
		return nil, errInstalled
	}
	if v.kind == "metadata" || v.kind == "directory" {
		if keep {
			return nil, errInstalled
		}
		return nil, nil // NEVER read/hash pwd.db/PGDATA
	}
	if keep && r.policy.cap > localidentity.MaxBytes {
		return nil, errInstalled
	}
	var scratch [65536]byte
	h := sha256.New()
	var out []byte
	var total int64
	for {
		if !live() {
			return nil, errInstalled
		}
		count := min(int64(len(scratch)), r.policy.cap+1-total)
		if count < 1 {
			return nil, errInstalled
		}
		n, e := r.held.readAt(scratch[:count], total)
		if !live() || n < 0 || int64(n) > count || n == 0 && e == nil || e != nil && e != io.EOF {
			return nil, errInstalled
		}
		total += int64(n)
		if total > r.policy.cap {
			return nil, errInstalled
		}
		_, _ = h.Write(scratch[:n])
		if keep {
			out = append(out, scratch[:n]...)
		}
		if e == io.EOF {
			break
		}
	}
	if total != v.bytes || (!observeOnly || r.policy.row.sha != "") && hex.EncodeToString(h.Sum(nil)) != r.policy.row.sha {
		return nil, errInstalled
	}
	after, e := r.held.observe()
	if e != nil || after != v || !live() {
		return nil, errInstalled
	}
	return out, nil
}
func (s *installedSourceState) guardLocked() error {
	if !s.rootGuard() || len(s.records) < 16 {
		return errInstalled
	}
	var public [3][]byte
	for i, r := range s.records {
		keep := i >= 11 && i <= 13 // manifest/seed + five tools + first four seed sources
		b, e := s.read(r, keep)
		if e != nil {
			return errInstalled
		}
		if keep {
			switch i {
			case 11:
				public[0] = b
			case 12:
				public[1] = b
			case 13:
				public[2] = b
			}
		}
	}
	inv, e := localidentity.Parse(public[0], public[1], public[2])
	if e != nil {
		return errInstalled
	}
	peer := func(i int) (localidentity.Account, bool) {
		v := s.seed.identities[i]
		uid, ok := installedPositiveID(v.uid)
		gid, valid := installedPositiveID(v.gid)
		return localidentity.Account{Name: v.name, UID: uid, PrimaryGID: gid}, ok && valid
	}
	w, ok := peer(1)
	m, valid := peer(2)
	pg, pgOK := peer(3)
	op, opOK := installedPositiveID(s.seed.operator)
	socket, socketOK := installedPositiveID(s.seed.socket)
	if !ok || !valid || !pgOK || !opOK || !socketOK {
		return errInstalled
	}
	_, e = inv.CatalogPlan(localidentity.Expectations{Writer: w, Migrator: m, Postgres: pg, OperatorGID: op, SocketGID: socket})
	if e != nil || !s.rootGuard() {
		return errInstalled
	}
	return nil
}

func installedPositiveID(v int64) (uint32, bool) {
	if v < 1 || v > 2147483647 {
		return 0, false
	}
	return uint32(v), true
}
func (s *installedSourceState) guard() error {
	if s == nil || !s.opMu.TryLock() {
		if s != nil {
			s.fail()
		}
		return errInstalled
	}
	defer s.opMu.Unlock()
	if s.guardLocked() != nil {
		s.fail()
		return errInstalled
	}
	return nil
}

// Target bytes and expected process/socket values remain detached comparisons.
// Successful sealing supplies no actual server/process/socket or launch authority.
func (s *installedSourceState) seal(b []byte, want installedTarget) error {
	if s == nil || !s.opMu.TryLock() {
		if s != nil {
			s.fail()
		}
		return errInstalled
	}
	defer s.opMu.Unlock()
	if s.sealed || s.guardLocked() != nil {
		s.fail()
		return errInstalled
	}
	s.sealed = true // consume before validation/acquisition; no failed retry
	if _, e := parseInstalledTarget(b, want, s.bundle, s.seed); e != nil {
		s.fail()
		return errInstalled
	}
	owned := bytes.Clone(b)
	h, e := s.ops.seal(s.ctx, s.seed.socket, owned)
	if h != nil {
		targetPath := childTargetPath
		if s.full {
			targetPath = fullChildTargetPath
		}
		p := installedSourcePolicy{row: installedFile{path: targetPath, kind: "content", uid: 0, gid: s.seed.socket, mode: 0440, bytes: int64(len(owned)), links: 1, sha: want.digest}, cap: 8192}
		r := &installedSourceRecord{held: h, policy: p}
		s.records = append(s.records, r)
		if e == nil {
			r.before, e = h.observe()
			if e == nil && !installedSourceMatches(r.before, p) {
				e = errInstalled
			}
		}
	}
	if e != nil || h == nil || s.guardLocked() != nil {
		s.fail()
		return errInstalled
	}
	return nil
}
func (s *installedSourceState) close() error {
	if s == nil {
		return errInstalled
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.mu.Unlock()
		if s.stopWall() {
			close(s.wallDone)
		}
		s.cancel()
		<-s.wallDone
		// A pending open/read/observe/seal method stays rooted until it returns.
		s.opMu.Lock()
		defer s.opMu.Unlock()
		for i := len(s.records) - 1; i >= 0; i-- {
			r := s.records[i]
			if !r.closed {
				r.closed = true
				if r.held.close() != nil {
					s.closeErr = errCleanup
				}
			}
		}
		if s.closeErr == nil {
			installedSourceRoots.Lock()
			delete(installedSourceRoots.held, s)
			installedSourceRoots.Unlock()
		}
		// Failed validation remains terminal even after every local FD joins.
		s.mu.Lock()
		s.failed = true
		s.mu.Unlock()
	})
	return s.closeErr
}

// Value copies share the terminal state and every resource/close outcome.
func (s *installedSources) guard() error {
	if s == nil || s.state == nil {
		return errInstalled
	}
	return s.state.guard()
}
func (s *installedSources) seal(b []byte, want installedTarget) error {
	if s == nil || s.state == nil {
		return errInstalled
	}
	return s.state.seal(b, want)
}
func (s *installedSources) close() error {
	if s == nil || s.state == nil {
		return errInstalled
	}
	return s.state.close()
}
