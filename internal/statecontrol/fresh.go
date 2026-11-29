// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"encoding/binary"

	"github.com/gonz0w/aervium-core/internal/durableendpoint"
)

const (
	freshOpening uint8 = iota + 1
	freshReady
	freshPrepared
)

type freshState struct {
	phase    uint8
	key      KeyLifetime
	floor    UTC
	prepared HydratedState
	endpoint durableendpoint.Snapshot
}

// BeginFresh retains the ORIGINAL outer transaction across fixed stages. These
// uncommitted acknowledgements confer no parent custody/Seal/commit authority.
// Same-attempt registration provenance remains the fixed original worker/parent
// responsibility; SQL cannot distinguish a prior orphan registration.
func (c *Control) BeginFresh(key KeyLifetime) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.installer || c.failed || c.fresh != nil || !validKey(key) || !live(c.ctx) {
		return Outcome{}, ErrRejected
	}
	if c.session.closed() || c.session.status() != 'I' {
		c.failed = true
		c.retain()
		return Outcome{}, ErrCleanup
	}
	c.fresh = &freshState{phase: freshOpening, key: key}
	c.commitEntered = false
	c.streaming = true
	c.retain()
	rows, e := c.read(c.ctx, qSession, 'I')
	if e != nil || len(rows) != 1 || string(rows[0][0]) != "postgres" || string(rows[0][1]) != "postgres" || string(rows[0][2]) != "on" || string(rows[0][3]) != "on" || string(rows[0][4]) != "on" || string(rows[0][5]) != "t" || string(rows[0][6]) != "hex" {
		c.failed = true
		return Outcome{}, ErrCleanup
	}
	tag, e := c.exec(c.ctx, beginSQL)
	if e != nil || tag != "BEGIN" || c.session.status() != 'T' || !c.dependencyLive(c.ctx) {
		return c.failFresh()
	}
	rows, e = c.read(c.ctx, qAnchor, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" || c.manifest(c.ctx) != nil {
		return c.failFresh()
	}
	if c.freshEmpty(c.ctx) != nil {
		return c.failFresh()
	}
	at, e := c.freshRegistration(c.ctx, true)
	if e != nil {
		return c.failFresh()
	}
	c.fresh.floor = at
	return c.pauseFresh(freshReady)
}
func (c *Control) freshEmpty(ctx context.Context) error {
	h := &hydration{c: c}
	if h.foreign(ctx) != nil {
		return ErrRejected
	}
	rows, e := c.read(ctx, qCounts, 'T')
	if e != nil || len(rows) != 1 {
		return ErrRejected
	}
	for i, b := range rows[0] {
		want := "0"
		if i < 4 {
			want = "1"
		}
		if string(b) != want {
			return ErrRejected
		}
	}
	return nil
}
func (c *Control) freshRegistration(ctx context.Context, zero bool) (UTC, error) {
	rows, e := c.read(ctx, qRegistration, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || !bytes.Equal(rows[0][2], byteaText(c.fresh.key.ID[:])) {
		return UTC{}, ErrRejected
	}
	slot, a := decimal(rows[0][3], 4096)
	attempts, b := decimal(rows[0][4], 16777216)
	at, e := utcAt(rows[0], 5)
	if !a || slot != uint64(c.fresh.key.Slot) || !b || zero && attempts != 0 || e != nil {
		return UTC{}, ErrRejected
	}
	return at, nil
}
func (c *Control) pauseFresh(phase uint8) (Outcome, error) {
	if !live(c.ctx) || !c.dependencyLive(c.ctx) || c.session.closed() || c.session.status() != 'T' {
		return c.failFresh()
	}
	c.fresh.phase = phase
	c.clearFreshDependency()
	return Outcome{Commit: NoCommitAttempt}, nil
}
func (c *Control) clearFreshDependency() {
	if c.dependencyCancel != nil {
		c.dependencyCancel()
	}
	c.dependencyCtx = nil
	c.dependencyCancel = nil
	c.streaming = false
}
func (c *Control) resumeFresh(phase uint8) error {
	if c.failed || !c.installer || c.fresh == nil || c.fresh.phase != phase {
		return ErrRejected
	}
	if !live(c.ctx) || c.session.closed() || c.session.status() != 'T' {
		c.failed = true
		c.retain()
		return ErrCleanup
	}
	c.streaming = true
	return nil
}
func (c *Control) failFresh() (Outcome, error) {
	c.failed = true
	ctx := c.currentDependency(c.ctx)
	if !live(ctx) || !live(c.ctx) {
		c.clearFreshDependency()
		return Outcome{}, ErrCleanup
	}
	out, e := c.abort(ctx)
	c.clearFreshDependency()
	if out.Commit == RolledBack {
		c.fresh = nil
	}
	return out, e
}
func (c *Control) PrepareFresh(input FreshState) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if e := c.resumeFresh(freshReady); e != nil {
		return Outcome{}, e
	}
	at, e := c.freshRegistration(c.ctx, false)
	if e != nil || !beforeOrEqual(c.fresh.floor, at) || c.freshEmpty(c.ctx) != nil {
		return c.failFresh()
	}
	owned, endpoint, e := validateFresh(c.currentDependency(c.ctx), input, c.binding, c.fresh.key, at)
	if e != nil {
		return c.failFresh()
	}
	if c.insertFresh(c.ctx, owned) != nil {
		return c.failFresh()
	}
	h, e := c.reloadFresh(c.ctx)
	if e != nil || !freshReadbackMatches(h, owned) {
		return c.failFresh()
	}
	c.fresh.prepared = h
	c.fresh.endpoint = endpoint
	return c.pauseFresh(freshPrepared)
}
func (c *Control) reloadFresh(ctx context.Context) (HydratedState, error) {
	h, e := c.hydrateHeld(ctx)
	if e != nil {
		return HydratedState{}, e
	}
	return h.state, nil
}
func (c *Control) hydrateHeld(ctx context.Context) (*hydration, error) {
	h := &hydration{c: c, objects: make(map[string]lifetime), secretIDs: make(map[[16]byte]bool), keys: make(map[[16]byte]bool), principals: make(map[string]int), credentials: make(map[string]int)}
	var e error
	h.state.Control, e = c.loadRestart(ctx)
	if e != nil {
		return nil, e
	}
	if h.foreign(ctx) != nil || h.wrapping(ctx) != nil || h.history(ctx) != nil || h.livePrincipals(ctx) != nil || h.policies(ctx) != nil || h.liveCredentials(ctx) != nil || h.secrets(ctx) != nil || h.endpoint(ctx) != nil || h.audit(ctx) != nil || h.foreign(ctx) != nil || h.complete(ctx) != nil {
		return nil, ErrRejected
	}
	return h, nil
}
func (c *Control) CommitFresh(confirmed UTC) (HydratedState, Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return HydratedState{}, Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if e := c.resumeFresh(freshPrepared); e != nil {
		return HydratedState{}, Outcome{}, e
	}
	bad := func() (HydratedState, Outcome, error) { out, e := c.failFresh(); return HydratedState{}, out, e }
	if !validUTC(confirmed) || !beforeOrEqual(c.fresh.prepared.Control.Watermark, confirmed) {
		return bad()
	}
	// Re-lock the SAME anchor on the SAME original transaction, then compare its
	// independently committed watermark. No second connection re-locks the anchor.
	rows, e := c.read(c.ctx, qAnchor, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" {
		return bad()
	}
	rows, e = c.read(c.ctx, qWatermark, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) {
		return bad()
	}
	actual, e := utcAt(rows[0], 2)
	if e != nil || actual != confirmed {
		return bad()
	}
	if c.fresh.endpoint.CheckAt(durableendpoint.UTC{Seconds: confirmed.Seconds, Nanoseconds: confirmed.Nanoseconds}) != nil {
		return bad()
	}
	return c.commitFreshOriginal(confirmed)
}

// Only reached after the original locked read and public-certificate time gate.
// Kept separate for pure acknowledgement fault tests, never exported or caller-selected.
func (c *Control) commitFreshOriginal(confirmed UTC) (HydratedState, Outcome, error) {
	state := c.fresh.prepared
	bad := func() (HydratedState, Outcome, error) { out, e := c.failFresh(); return HydratedState{}, out, e }
	tag, e := c.exec(c.ctx, "COMMIT")
	if !c.commitEntered {
		return bad()
	}
	if e == nil && tag == "ROLLBACK" && c.session.status() == 'I' && !c.session.closed() {
		c.failed = true
		if !c.dependencyLive(c.ctx) {
			return HydratedState{}, Outcome{Commit: CommitUnknown}, ErrCleanup
		}
		c.release()
		c.fresh = nil
		c.clearFreshDependency()
		return HydratedState{}, Outcome{Commit: RolledBack}, ErrRejected
	}
	if e != nil || tag != "COMMIT" || c.session.status() != 'I' || c.session.closed() {
		c.failed = true
		c.clearFreshDependency()
		return HydratedState{}, Outcome{Commit: CommitUnknown}, ErrCommitUnknown
	}
	out := Outcome{Commit: Committed}
	if !c.dependencyLive(c.ctx) {
		c.failed = true
		c.clearFreshDependency()
		return HydratedState{}, out, ErrUnusable
	}
	state.Control.Watermark = confirmed
	c.fresh = nil
	c.clearFreshDependency()
	c.release()
	return state, out, nil
}
func (c *Control) AbortFresh() (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if c.fresh == nil {
		return Outcome{}, ErrRejected
	}
	if c.failed {
		return Outcome{}, ErrCleanup
	}
	if !live(c.ctx) || c.session.closed() {
		c.failed = true
		c.retain()
		return Outcome{}, ErrCleanup
	}
	c.streaming = true
	if _, e := c.nextDependency(c.ctx); e != nil {
		return c.failFresh()
	}
	out, e := c.failFresh()
	if out.Commit == RolledBack && e == ErrRejected {
		return out, nil
	}
	return out, e
}
func freshGeneration(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}
