// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Change describes one offline operation. Rewrapped holds exactly the retained
// records under Key. Attempts is the new lifetime's observed ledger count,
// including consumed attempts that produced no live record.
type Change struct {
	Key       statecontrol.KeyLifetime
	Attempts  uint32
	Decision  statecontrol.UTC
	Rewrapped []statecontrol.SealedRecord
	RequestID [16]byte
	EventIDs  [2][16]byte
	LatencyUS uint64
}

// FreshAuthority supplies only the replacement material for a restore.
// The source selects the immutable bootstrap owner, account and retained keys.
type FreshAuthority struct {
	ID         string
	Generation uint64
	Issued     statecontrol.UTC
	Signing    statecontrol.SealedRecord
	Secrets    [3]statecontrol.SealedRecord // CA, leaf, cursor in contract order
	CA, Leaf   []byte
}

// Candidate contains the proposed state and the two rows charged to its
// audit summary. It is detached evidence only, never authority to write or bind.
type Candidate struct {
	State statecontrol.HydratedState
	Pair  [2]durableaudit.EventRow
}

func (Change) String() string             { return "[recovery change redacted]" }
func (c Change) GoString() string         { return c.String() }
func (FreshAuthority) String() string     { return "[fresh authority redacted]" }
func (f FreshAuthority) GoString() string { return f.String() }
func (Candidate) String() string          { return "[recovery candidate redacted]" }
func (c Candidate) GoString() string      { return c.String() }

// BuildRotation retains all live identities and endpoint bindings. This
// metadata-only path does not inspect a ring. Use KeyStage for readback.
func BuildRotation(source *statecontrol.StateIterator, c Change) (*Candidate, error) {
	return build(source, c, nil)
}

// BuildRestore replaces bootstrap and endpoint authority, discards sessions
// and disables every other retained key. Use KeyStage to also check ring and
// lifetime readback. Neither builder opens sealed data.
func BuildRestore(source *statecontrol.StateIterator, c Change, f FreshAuthority) (*Candidate, error) {
	return build(source, c, &f)
}

func build(source *statecontrol.StateIterator, c Change, f *FreshAuthority) (*Candidate, error) {
	old, err := read(source)
	if err != nil {
		return nil, err
	}
	return buildSnapshot(old, c, f)
}

func buildSnapshot(old *snapshot, c Change, f *FreshAuthority) (*Candidate, error) {
	if old.Control.WrappingLifetimes >= maxLifetimes || !statecontrol.AuditCapacity(old.Audit, 2) ||
		!validTime(c.Decision) || !ordered(old.Control.Watermark, c.Decision) || len(c.Rewrapped) > len(old.records) {
		return nil, statecontrol.ErrRejected
	}
	plan, err := recordPlan(old, c.Key, f != nil)
	if err != nil || len(c.Rewrapped) != len(plan.Rewrap) || c.Attempts < plan.Required {
		return nil, statecontrol.ErrRejected
	}
	// Match by the complete expected context, independent of input ordering.
	replacements := make(map[secretformat.Context][]byte, len(c.Rewrapped))
	for _, r := range c.Rewrapped {
		if len(r.Context.Account) != 12 || len(r.Bytes) == 0 || len(r.Bytes) > 4172 || replacements[r.Context] != nil {
			return nil, statecontrol.ErrRejected
		}
		replacements[r.Context] = r.Bytes
	}
	retained := make(map[secretformat.ID]Rewrap, len(plan.Rewrap))
	for _, work := range plan.Rewrap {
		if replacements[work.To] == nil {
			return nil, statecontrol.ErrRejected
		}
		retained[work.From.Record] = work
	}

	next := old.HydratedState
	next.Control.ActiveKey = c.Key
	next.Control.WrappingLifetimes++
	next.Control.Attempts = c.Attempts
	next.Control.Watermark = c.Decision
	next.Credentials = make([]statecontrol.Credential, 0, len(old.Credentials)+1)
	action := "RotateWrappingKey"
	if f != nil {
		action = "Restore"
		if f.Generation <= old.Control.AllocationFloor || len(f.Signing.Context.Account) != 12 ||
			len(f.ID) != 20 || len(f.Signing.Bytes) != 106 || len(f.CA) > 8192 || len(f.Leaf) > 8192 {
			return nil, statecontrol.ErrRejected
		}
		next.Control.AllocationFloor = f.Generation
		next.Credentials = append(next.Credentials, statecontrol.Credential{
			ID: f.ID, OwnerID: old.Control.BootstrapID, Generation: f.Generation, Kind: accessKey,
			Status: "Active", Issued: f.Issued, Secret: f.Signing,
		})
		next.Endpoint.CA, next.Endpoint.Leaf = f.CA, f.Leaf
		next.Endpoint.Lifetimes += 3
		next.Endpoint.Certificates += 2
	}
	for i, purpose := range [...]secretformat.Purpose{secretformat.TLSCA, secretformat.TLSLeaf, secretformat.PaginationHMAC} {
		row := &next.Endpoint.Secrets[i]
		row.WrappingKeyID = c.Key.ID
		ctx := secretformat.Context{Environment: row.Binding.Environment, Account: row.Binding.Account,
			Record: row.RecordID, WrappingKey: c.Key.ID, Purpose: purpose}
		if f == nil {
			row.Envelope = replacements[ctx]
		} else {
			// Stage a new lifetime in the other of the two per-purpose slots.
			fresh := f.Secrets[i]
			ctx.Record = fresh.Context.Record
			if fresh.Context != ctx || len(fresh.Bytes) > 4172 {
				return nil, statecontrol.ErrRejected
			}
			row.RecordID, row.Slot, row.Envelope = ctx.Record, 3-row.Slot, fresh.Bytes
		}
		if len(row.Envelope) == 0 {
			return nil, statecontrol.ErrRejected
		}
	}
	for _, k := range old.Credentials {
		work, keep := retained[k.Secret.Context.Record]
		if !keep {
			continue
		}
		if work.Disable {
			k.Status = "Inactive"
		}
		k.Secret.Context = work.To
		k.Secret.Bytes = replacements[work.To]
		next.Credentials = append(next.Credentials, k)
	}

	pair, err := appendPair(&next, c, action)
	if err != nil {
		return nil, err
	}
	// Reassemble through the same record checks as restart. This also detaches
	// every nested buffer from the caller before anything can escape.
	checked, err := read(next.Iterator())
	if err != nil || compareSnapshots(old, checked, f != nil) != nil {
		return nil, statecontrol.ErrRejected
	}
	return &Candidate{State: checked.HydratedState, Pair: pair}, nil
}

// The caller has reserved capacity for both maximum-size records. Charge
// only canonical bytes, leaving the exported prefix unchanged.
func appendPair(s *statecontrol.HydratedState, c Change, action string) ([2]durableaudit.EventRow, error) {
	var pair [2]durableaudit.EventRow
	b := s.Control.Binding
	r := durableaudit.Record{Binding: durableaudit.Binding{Environment: b.Environment, Account: string(b.Account[:])},
		RequestID: c.RequestID, Time: durableaudit.UTC(c.Decision), Service: "operator", Action: action,
		Phase: "attempt", Result: "attempt", LatencyUS: c.LatencyUS}
	for i, id := range c.EventIDs {
		if i == 1 {
			r.Phase, r.Result = "result", "success"
		}
		r.EventID = id
		r.Sequence = s.Audit.Records + 1
		data, err := durableaudit.Encode(r)
		n := len(data)
		if err != nil || n < 1 || n > durableaudit.MaxRecordBytes {
			return [2]durableaudit.EventRow{}, statecontrol.ErrRejected
		}
		pair[i] = durableaudit.EventRow{Binding: r.Binding, Sequence: r.Sequence, EventID: id, Contract: 1, Canonical: data, RecordBytes: uint32(n)}
		s.Audit.Records++
		s.Audit.PendingRecords++
		s.Audit.PendingBytes += uint64(n)
	}
	batch := statecontrol.ExportBatch{Binding: b, ExportedThrough: s.Audit.Records - 2, LastSequence: s.Audit.Records, Rows: pair[:]}
	if batch.Validate() != nil {
		return [2]durableaudit.EventRow{}, statecontrol.ErrRejected
	}
	return pair, nil
}
