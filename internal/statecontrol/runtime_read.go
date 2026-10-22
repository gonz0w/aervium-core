// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"encoding/binary"
	"math"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
)

type runtimeReadState struct {
	deadline time.Time
	loaded   bool
	endpoint bool
	at       UTC
	audit    durableaudit.Summary
	ids      map[string]bool
}

// BeginRead retains the original writer outer transaction. Its staged reply is
// not authorization: the fixed parent still authenticates under its own custody.
func (c *Control) BeginRead() (Outcome, error) { return c.beginRead(false) }

// BeginEndpoint is the fixed TLS-only read boundary, never an identity action.
func (c *Control) BeginEndpoint() (Outcome, error) { return c.beginRead(true) }
func (c *Control) beginRead(endpoint bool) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if c.installer || c.failed || c.fresh != nil || c.runtimeRead != nil || !live(c.ctx) {
		return Outcome{}, ErrRejected
	}
	d := c.currentCeiling()
	if !time.Now().Before(d) || d.After(time.Now().Add(5*time.Second)) {
		return Outcome{}, ErrRejected
	}
	if c.session.closed() || c.session.status() != 'I' {
		c.failed = true
		c.retain()
		return Outcome{}, ErrCleanup
	}
	c.runtimeRead = &runtimeReadState{deadline: d, endpoint: endpoint}
	c.streaming = true
	c.commitEntered = false
	c.retain()
	rows, e := c.read(c.ctx, qSession, 'I')
	if e != nil || len(rows) != 1 || string(rows[0][0]) != "aervium_runtime" || string(rows[0][1]) != "aervium_runtime" || string(rows[0][2]) != "on" || string(rows[0][3]) != "on" || string(rows[0][4]) != "on" || string(rows[0][5]) != "t" || string(rows[0][6]) != "hex" {
		return c.failRead()
	}
	tag, e := c.exec(c.ctx, beginSQL)
	if e != nil || tag != "BEGIN" || c.session.status() != 'T' || !c.readLive() {
		return c.failRead()
	}
	rows, e = c.read(c.ctx, qAnchor, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" || c.manifest(c.ctx) != nil {
		return c.failRead()
	}
	return c.pauseRead()
}
func (c *Control) readLive() bool {
	return c.runtimeRead != nil && !c.failed && live(c.ctx) && time.Now().Before(c.runtimeRead.deadline) && !c.session.closed()
}
func (c *Control) resumeRead() bool {
	if !c.readLive() || c.installer || c.session.status() != 'T' {
		return false
	}
	c.streaming = true
	return true
}
func (c *Control) pauseRead() (Outcome, error) {
	if !c.readLive() || !c.dependencyLive(c.ctx) || c.session.status() != 'T' {
		return c.failRead()
	}
	c.clearFreshDependency()
	return Outcome{}, nil
}
func (c *Control) failRead() (Outcome, error) {
	if c.failed {
		return Outcome{}, ErrCleanup
	}
	c.failed = true
	ctx := c.currentDependency(c.ctx)
	if c.runtimeRead == nil || !live(ctx) || !time.Now().Before(c.runtimeRead.deadline) {
		c.clearFreshDependency()
		return Outcome{}, ErrCleanup
	}
	out, e := c.abort(ctx)
	c.clearFreshDependency()
	if out.Commit == RolledBack {
		c.runtimeRead = nil
	}
	return out, e
}

// LoadRead observes current state after the parent's independent durable time
// confirmation, while the SAME original anchor remains locked. No COMMIT occurs.
func (c *Control) LoadRead(at UTC) (HydratedState, Outcome, error)     { return c.loadRead(at, false) }
func (c *Control) LoadEndpoint(at UTC) (HydratedState, Outcome, error) { return c.loadRead(at, true) }
func (c *Control) loadRead(at UTC, endpoint bool) (HydratedState, Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return HydratedState{}, Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	bad := func() (HydratedState, Outcome, error) { o, e := c.failRead(); return HydratedState{}, o, e }
	if !c.resumeRead() || c.runtimeRead.loaded || c.runtimeRead.endpoint != endpoint || !validUTC(at) {
		return bad()
	}
	rows, e := c.read(c.ctx, qWatermark, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) {
		return bad()
	}
	actual, e := utcAt(rows[0], 2)
	if e != nil || actual != at {
		return bad()
	}
	state, e := c.reloadFresh(c.ctx)
	if e != nil || state.Control.Watermark != at {
		return bad()
	}
	c.runtimeRead.loaded = true
	if !endpoint && (state.Audit.Records == math.MaxUint64 || state.Audit.PendingRecords >= 10000 || state.Audit.PendingBytes > 16777216-2048) {
		return bad()
	}
	c.runtimeRead.at = at
	c.runtimeRead.audit = state.Audit
	c.runtimeRead.ids = make(map[string]bool, len(state.Principals))
	for _, p := range state.Principals {
		c.runtimeRead.ids[p.ID] = true
	}
	o, e := c.pauseRead()
	if e != nil {
		return HydratedState{}, o, e
	}
	return state, o, nil
}

const runtimeExportSQL = `UPDATE aervium_audit.export_state SET last_sequence=$3,pending_records=$4,pending_bytes=$5 WHERE environment_id=$1 AND account_id=$2 AND record_contract=1 AND last_sequence=$6 AND pending_records=$7 AND pending_bytes=$8`

func runtimeProjection(sql string) (Projection, bool) {
	if sql == runtimeExportSQL {
		return Projection{ID: "runtime-read-audit-counters", CommandTag: "UPDATE 1", TxStatuses: "T"}, true
	}
	return Projection{}, false
}

// CompleteRead appends one fixed read/rejection result and commits before any
// response is deliverable. The sequence and counters come from locked SQL state,
// never a parent-supplied counter. No identity mutation is implemented here.
func (c *Control) CompleteRead(record durableaudit.Record) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.resumeRead() || !c.runtimeRead.loaded || c.runtimeRead.endpoint {
		return c.failRead()
	}
	h := c.runtimeRead
	allowed := record.Service == "sts" && record.Action == "GetCallerIdentity"
	if record.Binding != (durableaudit.Binding{Environment: c.binding.Environment, Account: string(c.binding.Account[:])}) || !allowed || record.Sequence != 0 || record.Phase != "result" || record.Time != (durableaudit.UTC{Seconds: h.at.Seconds, Nanoseconds: h.at.Nanoseconds}) {
		return c.failRead()
	}
	if record.Result == "success" && (record.PrincipalID == "" || record.ResourceID != record.PrincipalID) || record.Result == "error" && (record.PrincipalID != "" || record.ResourceID != "") {
		return c.failRead()
	}
	for _, id := range []string{record.PrincipalID, record.ResourceID} {
		if id != "" && !h.ids[id] {
			return c.failRead()
		}
	}
	rows, e := c.read(c.ctx, qAuditState, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" {
		return c.failRead()
	}
	r := rows[0]
	last, a := u64bytes(r[3])
	exported, b := u64bytes(r[4])
	count, d := decimal(r[5], 10000)
	size, f := decimal(r[6], 16777216)
	// Reserve the full worst-case result BEFORE the parent decision can commit;
	// the LoadRead snapshot has independently validated the exact prior counters.
	if !a || !b || exported > last || !d || count >= 10000 || !f || size > 16777216-2048 || last == math.MaxUint64 || h.audit.Records != last || uint64(h.audit.PendingRecords) != count || h.audit.PendingBytes != size {
		return c.failRead()
	}
	record.Sequence = last + 1
	canonical, e := durableaudit.Encode(record)
	if e != nil || len(canonical) > 2048 {
		return c.failRead()
	}
	n := len(canonical)
	if n < 1 || n > 2048 {
		return c.failRead()
	}
	newSize := size + uint64(n)
	if newSize > 16777216 {
		return c.failRead()
	}
	var seq, old [8]byte
	binary.BigEndian.PutUint64(seq[:], record.Sequence)
	binary.BigEndian.PutUint64(old[:], last)
	if count > 9999 || size > 16777216 {
		return c.failRead()
	}
	tag, e := c.exec(c.ctx, freshAuditSQL, c.binding.Environment[:], c.binding.Account[:], seq[:], record.EventID[:], canonical, int32(n))
	if e != nil || tag != "INSERT 0 1" || c.session.status() != 'T' || !c.readLive() {
		return c.failRead()
	}
	tag, e = c.exec(c.ctx, runtimeExportSQL, c.binding.Environment[:], c.binding.Account[:], seq[:], int32(count+1), int64(newSize), old[:], int32(count), int64(size))
	if e != nil || tag != "UPDATE 1" || c.session.status() != 'T' || !c.readLive() {
		return c.failRead()
	}
	return c.commitRead()
}

// CompleteEndpoint commits only the original fixed read-only endpoint stage.
// It supplies no identity decision, audit event or detached key permission.
func (c *Control) CompleteEndpoint() (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.resumeRead() || !c.runtimeRead.loaded || !c.runtimeRead.endpoint {
		return c.failRead()
	}
	return c.commitRead()
}
func (c *Control) commitRead() (Outcome, error) {
	tag, e := c.exec(c.ctx, "COMMIT")
	if !c.commitEntered {
		return c.failRead()
	}
	if e == nil && tag == "ROLLBACK" && c.session.status() == 'I' && !c.session.closed() && c.dependencyLive(c.ctx) && c.readLive() {
		c.failed = true
		c.runtimeRead = nil
		c.clearFreshDependency()
		c.release()
		return Outcome{Commit: RolledBack}, ErrRejected
	}
	if e != nil || tag != "COMMIT" || c.session.status() != 'I' || c.session.closed() {
		c.failed = true
		c.clearFreshDependency()
		return Outcome{Commit: CommitUnknown}, ErrCommitUnknown
	}
	if !c.dependencyLive(c.ctx) || !c.readLive() {
		c.failed = true
		c.clearFreshDependency()
		return Outcome{Commit: Committed}, ErrUnusable
	}
	c.runtimeRead = nil
	c.clearFreshDependency()
	c.release()
	return Outcome{Commit: Committed}, nil
}
func (c *Control) AbortRead() (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if c.runtimeRead == nil {
		return Outcome{}, ErrRejected
	}
	out, e := c.failRead()
	if out.Commit == RolledBack {
		return out, nil
	}
	return out, e
}
