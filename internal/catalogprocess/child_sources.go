// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

const childBundlePath = "/usr/local/share/aervium-schema-role/launch-v1.json"
const childSeedPath = "/usr/local/share/aervium-schema-role/seed-v1.json"
const childTargetPath = "/var/run/aervium-schema-role/target-v1.json"

// Read-only child custody. Observed bundle/seed/target hashes remain provisional
// comparisons until the actual inherited parent admits this target/fixture.
// This object neither owns root's server nor creates reviewed build authority.
type childSources struct{ state *childSourceState }
type childSourceState struct {
	mu, opMu                             sync.Mutex
	ctx, parent                          context.Context
	cancel                               context.CancelFunc
	openSource                           func(context.Context, installedSourcePolicy) (installedHeldSource, error)
	records                              []*installedSourceRecord
	full                                 bool
	bundle                               installedBundle
	seed                                 installedSeed
	target                               installedTarget
	complete, failed, closing, uncertain bool
	stop                                 func() bool
	done                                 chan struct{}
	closeOnce                            sync.Once
	closeErr                             error
}

var childSourceRoots = struct {
	sync.Mutex
	held map[*childSourceState]struct{}
}{held: make(map[*childSourceState]struct{})}

func (*childSources) String() string     { return "[child sources redacted]" }
func (p *childSources) GoString() string { return p.String() }
func registerChildSources(ctx context.Context, open func(context.Context, installedSourcePolicy) (installedHeldSource, error)) (*childSources, error) {
	if !inheritedPacketContext(ctx) || open == nil {
		return nil, errInstalled
	}
	work, cancel := context.WithCancel(ctx)
	s := &childSourceState{ctx: work, parent: ctx, cancel: cancel, openSource: open, done: make(chan struct{})}
	childSourceRoots.Lock()
	if len(childSourceRoots.held) != 0 {
		childSourceRoots.Unlock()
		cancel()
		return nil, errCleanup
	}
	childSourceRoots.held[s] = struct{}{}
	childSourceRoots.Unlock()
	s.stop = context.AfterFunc(work, func() { defer close(s.done); s.fail() })
	return &childSources{s}, nil
}
func newChildSources(ctx context.Context, open func(context.Context, installedSourcePolicy) (installedHeldSource, error)) (*childSources, error) {
	return newChildSourcesProfile(ctx, open, false)
}
func newChildSourcesProfile(ctx context.Context, open func(context.Context, installedSourcePolicy) (installedHeldSource, error), full bool) (*childSources, error) {
	p, e := registerChildSources(ctx, open)
	if e != nil {
		return nil, e
	}
	s := p.state
	s.full = full
	s.opMu.Lock()
	e = s.metadata()
	if e == nil {
		e = s.acquireRest()
	}
	s.opMu.Unlock()
	if e != nil {
		s.fail()
		_ = p.close()
		return p, errInstalled
	}
	return p, nil
}
func (s *childSourceState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && !s.closing && liveContext(s.ctx)
}
func (s *childSourceState) fail() { s.mu.Lock(); s.failed = true; s.mu.Unlock(); s.cancel() }
func (s *childSourceState) acquire(p installedSourcePolicy, provisional bool) ([]byte, error) {
	if !s.live() || len(s.records) >= 13 {
		return nil, errInstalled
	}
	h, e := s.openSource(s.ctx, p)
	if h == nil {
		s.uncertain = true
		return nil, errInstalled
	}
	r := &installedSourceRecord{held: h, policy: p}
	s.records = append(s.records, r)
	if e != nil || !s.live() {
		return nil, errInstalled
	}
	r.before, e = h.observe()
	if e != nil || !installedSourceMatches(r.before, p) {
		return nil, errInstalled
	}
	b, e := readInstalledRecord(s.live, r, provisional, provisional)
	if e != nil {
		return nil, errInstalled
	}
	if provisional {
		r.policy.row.sha = installedHash(b)
	}
	return b, nil
}
func (s *childSourceState) metadata() error {
	bundlePath, seedPath := childBundlePath, childSeedPath
	if s.full {
		bundlePath, seedPath = fullChildBundlePath, fullChildSeedPath
	}
	b, e := s.acquire(installedSourcePolicy{row: installedFile{path: bundlePath, kind: "content", mode: 0444, links: 1}, cap: 16384}, true)
	if e != nil {
		return errInstalled
	}
	if s.full {
		s.bundle, e = parseFullInstalledBundle(b, installedHash(b))
	} else {
		s.bundle, e = parseInstalledBundle(b, installedHash(b))
	}
	if e != nil {
		return errInstalled
	}
	b, e = s.acquire(installedSourcePolicy{row: installedFile{path: seedPath, kind: "content", mode: 0444, links: 1}, cap: 16384}, true)
	if e != nil {
		return errInstalled
	}
	s.seed, e = parseInstalledSeed(b, installedHash(b), s.bundle)
	return e
}
func (s *childSourceState) acquireRest() error {
	targetPath := childTargetPath
	if s.full {
		targetPath = fullChildTargetPath
	}
	b, e := s.acquire(installedSourcePolicy{row: installedFile{path: targetPath, kind: "content", gid: s.seed.socket, mode: 0440, links: 1}, cap: 8192}, true)
	if e != nil {
		return errInstalled
	}
	if s.full {
		s.target, e = observeFullInstalledTarget(b, s.bundle, s.seed)
	} else {
		s.target, e = observeInstalledTarget(b, s.bundle, s.seed)
	}
	if e != nil {
		return errInstalled
	}
	for _, tool := range s.bundle.tools {
		if _, e = s.acquire(installedSourcePolicy{row: installedFile{path: tool.path, kind: "content", mode: 0555, bytes: tool.bytes, links: 1, sha: tool.sha}, cap: 33554432}, false); e != nil {
			return errInstalled
		}
	}
	// Child never opens private PGDATA/config or password contents. pwd.db is
	// metadata-only, getent is separately pinned, and the three public texts are
	// checked against the seed AND the exact account/effective group plan.
	for i := 4; i < 9; i++ {
		cap := int64(localidentity.MaxBytes)
		if i >= 7 {
			cap = 8388608
		}
		if _, e = s.acquire(installedSourcePolicy{row: s.seed.files[i], cap: cap, pinnedStat: true}, false); e != nil {
			return errInstalled
		}
	}
	s.complete = true
	return s.guardLocked()
}
func (s *childSourceState) guardLocked() error {
	if !s.live() || !s.complete || len(s.records) != 13 {
		return errInstalled
	}
	var texts [3][]byte
	for i, r := range s.records {
		keep := i >= 8 && i <= 10
		b, e := readInstalledRecord(s.live, r, keep, false)
		if e != nil {
			return errInstalled
		}
		switch i {
		case 8:
			texts[0] = b
		case 9:
			texts[1] = b
		case 10:
			texts[2] = b
		}
	}
	inv, e := localidentity.Parse(texts[0], texts[1], texts[2])
	if e != nil {
		return errInstalled
	}
	peers := [3]localidentity.Account{}
	for i := range peers {
		a := s.seed.identities[i+1]
		uid, ok := installedPositiveID(a.uid)
		gid, valid := installedPositiveID(a.gid)
		if !ok || !valid {
			return errInstalled
		}
		peers[i] = localidentity.Account{Name: a.name, UID: uid, PrimaryGID: gid}
	}
	op, ok := installedPositiveID(s.seed.operator)
	socket, valid := installedPositiveID(s.seed.socket)
	if !ok || !valid {
		return errInstalled
	}
	_, e = inv.CatalogPlan(localidentity.Expectations{Writer: peers[0], Migrator: peers[1], Postgres: peers[2], OperatorGID: op, SocketGID: socket})
	if e != nil || !s.live() {
		return errInstalled
	}
	return nil
}
func (p *childSources) guard() error {
	if p == nil || p.state == nil {
		return errInstalled
	}
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return errInstalled
	}
	defer s.opMu.Unlock()
	if s.guardLocked() != nil {
		s.fail()
		return errInstalled
	}
	return nil
}
func (p *childSources) close() error {
	if p == nil || p.state == nil {
		return errCleanup
	}
	s := p.state
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.mu.Unlock()
		if s.stop() {
			close(s.done)
		}
		s.cancel()
		<-s.done
		s.opMu.Lock()
		defer s.opMu.Unlock()
		for i := len(s.records) - 1; i >= 0; i-- {
			r := s.records[i]
			r.closed = true
			if r.held.close() != nil {
				s.uncertain = true
			}
		}
		s.mu.Lock()
		failed := s.failed
		s.mu.Unlock()
		d, _ := s.parent.Deadline()
		if failed || s.uncertain || !liveContext(s.parent) || !time.Now().Before(d) {
			s.closeErr = errCleanup
		}
		if !s.uncertain {
			childSourceRoots.Lock()
			delete(childSourceRoots.held, s)
			childSourceRoots.Unlock()
		}
	})
	return s.closeErr
}
