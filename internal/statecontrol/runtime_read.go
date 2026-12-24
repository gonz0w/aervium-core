// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"math"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
)

type runtimeReadState struct {
	deadline               time.Time
	loaded                 bool
	endpoint               bool
	at                     UTC
	audit                  durableaudit.Summary
	ids                    map[string]bool
	service, action        string
	iam, mutation          bool
	snapshot               *hydration
	plan                   *mutationPlan
	proposal               *AllocationProposal
	refused, documentsRead bool
	prepared               *[2]durableaudit.Record
}

// BeginRead retains the original writer outer transaction. Its staged reply is
// not authorization: the fixed parent still authenticates under its own custody.
func (c *Control) BeginRead() (Outcome, error) { return c.beginRead(false, "sts", "GetCallerIdentity") }

// BeginEndpoint is the fixed TLS-only read boundary, never an identity action.
func (c *Control) BeginEndpoint() (Outcome, error) { return c.beginRead(true, "", "") }
func (c *Control) beginRead(endpoint bool, service, action string) (Outcome, error) {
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
	mutation, _ := IAMOperation(action)
	c.runtimeRead = &runtimeReadState{deadline: d, endpoint: endpoint, service: service, action: action, iam: action != "GetCallerIdentity" && !endpoint, mutation: mutation}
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
func (c *Control) LoadRead(at UTC) (HydratedState, Outcome, error) {
	return c.loadRead(at, false, false)
}
func (c *Control) LoadEndpoint(at UTC) (HydratedState, Outcome, error) {
	return c.loadRead(at, true, false)
}
func (c *Control) loadRead(at UTC, endpoint, iam bool) (HydratedState, Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return HydratedState{}, Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	bad := func() (HydratedState, Outcome, error) { o, e := c.failRead(); return HydratedState{}, o, e }
	if !c.resumeRead() || c.runtimeRead.loaded || c.runtimeRead.endpoint != endpoint || c.runtimeRead.iam != iam || !validUTC(at) {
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
	snapshot, e := c.hydrateHeld(c.ctx)
	if e != nil {
		return bad()
	}
	state := snapshot.state
	if state.Control.Watermark != at {
		return bad()
	}
	c.runtimeRead.loaded = true
	need := uint64(1)
	if c.runtimeRead.mutation {
		need = 2
	}
	if !endpoint && !AuditCapacity(state.Audit, need) {
		return bad()
	}
	if iam {
		c.runtimeRead.snapshot = snapshot
		state = cloneRuntimeState(state)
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
	if !c.resumeRead() || !c.runtimeRead.loaded || c.runtimeRead.endpoint || c.runtimeRead.prepared != nil {
		return c.failRead()
	}
	h := c.runtimeRead
	if record.Binding != (durableaudit.Binding{Environment: c.binding.Environment, Account: string(c.binding.Account[:])}) || record.Service != h.service || record.Action != h.action || record.Sequence != 0 || record.Phase != "result" || h.mutation && record.Result != "error" {
		return c.failRead()
	}
	at := UTC{Seconds: record.Time.Seconds, Nanoseconds: record.Time.Nanoseconds}
	if c.refreshIAMTime(at) != nil {
		return c.failRead()
	}
	if !h.iam && (record.Result == "success" && (record.PrincipalID == "" || record.ResourceID != record.PrincipalID) || record.Result == "error" && (record.PrincipalID != "" || record.ResourceID != "")) {
		return c.failRead()
	}
	if h.iam && record.Result == "success" && record.PrincipalID == "" {
		return c.failRead()
	}
	for _, id := range []string{record.PrincipalID, record.ResourceID} {
		if id != "" && !h.ids[id] {
			return c.failRead()
		}
	}
	if c.appendRuntimeAudit([]durableaudit.Record{record}) != nil {
		return c.failRead()
	}
	return c.commitRead()
}
func (c *Control) appendRuntimeAudit(records []durableaudit.Record) error {
	if len(records) < 1 || len(records) > 2 || !c.readLive() {
		return ErrRejected
	}
	h := c.runtimeRead
	rows, e := c.read(c.ctx, qAuditState, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" {
		return ErrRejected
	}
	r := rows[0]
	last, a := u64bytes(r[3])
	exported, b := u64bytes(r[4])
	count, d := decimal(r[5], 10000)
	size, f := decimal(r[6], 16777216)
	n := uint64(len(records))
	if !a || !b || exported > last || !d || count > 10000-n || !f || size > 16777216-2048*n || last > math.MaxUint64-n || h.audit.Records != last || uint64(h.audit.PendingRecords) != count || h.audit.PendingBytes != size {
		return ErrRejected
	}
	total := size
	for i, record := range records {
		record.Sequence = last + uint64(i) + 1
		canonical, e := durableaudit.Encode(record)
		length := len(canonical)
		if e != nil || length < 1 || length > 2048 {
			return ErrRejected
		}
		total += uint64(length)
		if c.freshInsert(c.ctx, freshAuditSQL, c.binding.Environment[:], c.binding.Account[:], freshGeneration(record.Sequence), record.EventID[:], canonical, int32(length)) != nil {
			return ErrRejected
		}
	}
	newCount := count + n
	if count > 10000 || newCount > 10000 || size > 16777216 || total > 16777216 {
		return ErrRejected
	}
	if c.mutationExec(runtimeExportSQL, "UPDATE 1", c.binding.Environment[:], c.binding.Account[:], freshGeneration(last+n), int32(newCount), int64(total), freshGeneration(last), int32(count), int64(size)) != nil {
		return ErrRejected
	}
	return nil
}

// CompleteEndpoint commits only the original fixed read-only endpoint stage.
// It supplies no identity decision, audit event or detached key permission.
func (c *Control) CompleteEndpoint(at UTC) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.resumeRead() || !c.runtimeRead.loaded || !c.runtimeRead.endpoint || c.refreshIAMTime(at) != nil {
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

// Pending audit limits apply to the uncheckpointed suffix only.
const (
	MaxPendingRecords = 10000
	MaxPendingBytes   = 16777216
)

// AuditCapacity checks space for the worst-case record set before parent entropy
// or private use. Exact encoded bytes are charged again before the actual write.
func AuditCapacity(a durableaudit.Summary, need uint64) bool {
	return need >= 1 && need <= 2 && a.Records <= math.MaxUint64-need &&
		a.PendingRecords <= MaxPendingRecords-need && a.PendingBytes <= MaxPendingBytes-durableaudit.MaxRecordBytes*need
}
