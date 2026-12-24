// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"sync"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/jackc/pgx/v5"
)

const MaxExportRecords = 64
const MaxExportBytes = 131072

// ExportBatch is detached committed evidence, never file-sync or checkpoint
// permission. The original exporter retains its own independent private copy.
type ExportBatch struct {
	Binding                       Binding
	ExportedThrough, LastSequence uint64
	Rows                          []durableaudit.EventRow
}

func (ExportBatch) String() string     { return "[durable export batch redacted]" }
func (v ExportBatch) GoString() string { return v.String() }

// Validate checks bounded canonical public evidence only, not native custody,
// committed server provenance, file completion or authority to checkpoint.
func (b ExportBatch) Validate() error {
	if !validBinding(b.Binding) || b.ExportedThrough > b.LastSequence || len(b.Rows) > MaxExportRecords || b.LastSequence-b.ExportedThrough > MaxPendingRecords {
		return ErrRejected
	}
	if len(b.Rows) == 0 {
		if b.ExportedThrough != b.LastSequence {
			return ErrRejected
		}
		return nil
	}
	previous := b.ExportedThrough
	ids := make(map[[16]byte]bool, len(b.Rows))
	total := 0
	var pair *durableaudit.Record
	for i, r := range b.Rows {
		n := len(r.Canonical)
		if n < 1 || n > 2048 {
			return ErrRejected
		}
		record, e := durableaudit.Parse(r.Canonical)
		if previous == math.MaxUint64 || r.Sequence != previous+1 || r.Sequence > b.LastSequence || r.Binding != (durableaudit.Binding{Environment: b.Binding.Environment, Account: string(b.Binding.Account[:])}) || r.Contract != 1 || r.RecordBytes != uint32(n) || e != nil || record.Binding != r.Binding || record.Sequence != r.Sequence || record.EventID != r.EventID || ids[r.EventID] {
			return ErrRejected
		}
		// A new copied prefix never ends between an admitted successful pair.
		// A pre-existing checkpoint may nevertheless precede a result record.
		if i == len(b.Rows)-1 && record.Phase == "attempt" {
			return ErrRejected
		}
		if pair != nil {
			p := pair
			if record.Phase != "result" || record.Result != "success" || record.RequestID != p.RequestID || record.Service != p.Service || record.Action != p.Action || record.PrincipalID != p.PrincipalID || record.Time != p.Time || record.EventID == p.EventID || record.LatencyUS < p.LatencyUS {
				return ErrRejected
			}
			pair = nil
		} else if record.Phase == "attempt" {
			copy := record
			pair = &copy
		}
		ids[r.EventID] = true
		previous = r.Sequence
		total += len(r.Canonical)
		if total > MaxExportBytes {
			return ErrRejected
		}
	}
	return nil
}
func cloneExport(b ExportBatch) ExportBatch {
	r := b
	r.Rows = make([]durableaudit.EventRow, len(b.Rows))
	for i, row := range b.Rows {
		r.Rows[i] = row
		r.Rows[i].Canonical = bytes.Clone(row.Canonical)
	}
	return r
}

type ExportControl struct{ state *exportControlState }
type exportControlState struct {
	mu       sync.Mutex
	c        *Control
	captured *ExportBatch
	failed   bool
}

func (ExportControl) String() string     { return "[durable exporter control redacted]" }
func (v ExportControl) GoString() string { return v.String() }

// NewExporter neither dials nor proves ownership of slot four. Its fixed child
// owner must retain the original non-guard connection and every cleanup join.
func NewExporter(ctx context.Context, conn *pgx.Conn, binding Binding) *ExportControl {
	return newExporter(newControl(ctx, &pgxSession{conn: conn}, binding, false))
}
func newExporter(c *Control) *ExportControl { return &ExportControl{state: &exportControlState{c: c}} }
func (x *ExportControl) usable() bool {
	return x != nil && x.state != nil && x.state.c != nil && x.state.c.controlState != nil && !x.state.c.installer
}

// ExportPrefix trims a trailing attempt from a bounded capture so a successful
// pair stays together. The caller must still validate the selected batch.
func ExportPrefix(rows []durableaudit.EventRow) ([]durableaudit.EventRow, error) {
	if len(rows) > MaxExportRecords {
		return nil, ErrRejected
	}
	if len(rows) > 0 {
		r, err := durableaudit.Parse(rows[len(rows)-1].Canonical)
		if err != nil {
			return nil, ErrRejected
		}
		if r.Phase == "attempt" {
			rows = rows[:len(rows)-1]
		}
	}
	return rows, nil
}

// CaptureExport completes its original read transaction before returning bytes.
// It does not hold the account anchor across any future file operation.
func (x *ExportControl) CaptureExport() (ExportBatch, Outcome, error) {
	if !x.usable() || !x.state.mu.TryLock() {
		return ExportBatch{}, Outcome{}, ErrRejected
	}
	defer x.state.mu.Unlock()
	s := x.state
	c := s.c
	if s.failed || s.captured != nil {
		return ExportBatch{}, Outcome{}, ErrRejected
	}
	batch := ExportBatch{Binding: c.binding}
	o, e := c.execute(func(ctx context.Context) error {
		if exportAnchor(c, ctx) != nil {
			return ErrRejected
		}
		state, e := exportCounters(c, ctx)
		if e != nil {
			return e
		}
		batch.ExportedThrough = state.exported
		batch.LastSequence = state.last
		rows, e := c.exportRows(ctx, state.exported, state.last)
		if e != nil {
			return e
		}
		expected := state.last - state.exported
		if expected > MaxExportRecords {
			expected = MaxExportRecords
		}
		if uint64(len(rows)) != expected {
			return ErrRejected
		}
		batch.Rows, e = ExportPrefix(rows)
		if e != nil {
			return ErrRejected
		}
		return batch.Validate()
	})
	if e != nil {
		s.failed = true
		return ExportBatch{}, o, e
	}
	if len(batch.Rows) > 0 {
		owned := cloneExport(batch)
		s.captured = &owned
	}
	return cloneExport(batch), o, nil
}

// CheckpointExport accepts no detached batch, counter or file-success flag.
// Only the original parent's fixed positive file/parent flush path invokes it.
func (x *ExportControl) CheckpointExport() (Outcome, error) {
	if !x.usable() || !x.state.mu.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer x.state.mu.Unlock()
	s := x.state
	c := s.c
	if s.failed || s.captured == nil {
		return Outcome{}, ErrRejected
	}
	b := s.captured
	o, e := c.execute(func(ctx context.Context) error {
		if exportAnchor(c, ctx) != nil {
			return ErrRejected
		}
		state, e := exportCounters(c, ctx)
		if e != nil || state.exported != b.ExportedThrough || state.last < b.LastSequence {
			return ErrRejected
		}
		last := b.Rows[len(b.Rows)-1].Sequence
		rows, e := c.exportRows(ctx, state.exported, last)
		if e != nil || len(rows) != len(b.Rows) {
			return ErrRejected
		}
		var count, size uint64
		for i, r := range rows {
			expected := b.Rows[i]
			if r.Binding != expected.Binding || r.Sequence != expected.Sequence || r.EventID != expected.EventID || r.Contract != expected.Contract || r.RecordBytes != expected.RecordBytes || !bytes.Equal(r.Canonical, expected.Canonical) {
				return ErrRejected
			}
			count++
			size += uint64(r.RecordBytes)
		}
		if count > state.count || size > state.size {
			return ErrRejected
		}
		if state.count > 10000 || state.size > 16777216 || state.count-count > 10000 || state.size-size > 16777216 {
			return ErrRejected
		}
		var through, old, current [8]byte
		binary.BigEndian.PutUint64(through[:], last)
		binary.BigEndian.PutUint64(old[:], state.exported)
		binary.BigEndian.PutUint64(current[:], state.last)
		tag, e := c.exec(ctx, exportCheckpointSQL, c.binding.Environment[:], c.binding.Account[:], through[:], int32(state.count-count), int64(state.size-size), old[:], current[:], int32(state.count), int64(state.size))
		if e != nil || tag != "UPDATE 1" {
			return ErrRejected
		}
		return nil
	})
	if e != nil {
		s.failed = true
		return o, e
	}
	s.captured = nil
	return o, nil
}

type exportCounterState struct{ last, exported, count, size uint64 }

func exportAnchor(c *Control, ctx context.Context) error {
	rows, e := c.read(ctx, qAnchor, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" || c.manifest(ctx) != nil {
		return ErrRejected
	}
	return nil
}
func exportCounters(c *Control, ctx context.Context) (exportCounterState, error) {
	var state exportCounterState
	rows, e := c.read(ctx, qAuditState, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][2]) != "1" {
		return state, ErrRejected
	}
	r := rows[0]
	last, a := u64bytes(r[3])
	old, b := u64bytes(r[4])
	count, d := decimal(r[5], 10000)
	size, f := decimal(r[6], 16777216)
	if !a || !b || !d || !f || old > last || last-old != count {
		return state, ErrRejected
	}
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], old)
	rows, e = c.read(ctx, qExportPending, 'T', c.binding.Environment[:], c.binding.Account[:], key[:])
	if e != nil || len(rows) != 1 {
		return state, ErrRejected
	}
	n, a := decimal(rows[0][0], 10000)
	bytes, b := decimal(rows[0][1], 16777216)
	minimum, d := u64bytes(rows[0][2])
	maximum, f := u64bytes(rows[0][3])
	if !a || !b || !d || !f || n != count || bytes != size || count == 0 && (minimum != 0 || maximum != 0) || count > 0 && (old == math.MaxUint64 || minimum != old+1 || maximum != last) {
		return state, ErrRejected
	}
	return exportCounterState{last, old, count, size}, nil
}
func (c *Control) exportRows(ctx context.Context, old, last uint64) ([]durableaudit.EventRow, error) {
	var after, ceiling [8]byte
	binary.BigEndian.PutUint64(after[:], old)
	binary.BigEndian.PutUint64(ceiling[:], last)
	rows, e := c.read(ctx, qExportRows, 'T', c.binding.Environment[:], c.binding.Account[:], after[:], ceiling[:])
	if e != nil {
		return nil, e
	}
	result := make([]durableaudit.EventRow, 0, len(rows))
	previous := old
	for _, r := range rows {
		seq, a := u64bytes(r[2])
		id, b := id16(r[3])
		canonical, d := boundedBytes(r[5], 2048)
		size, f := decimal(r[6], 2048)
		if !c.bound(r) || !a || !b || !d || !f || size < 1 || size > 2048 || previous == math.MaxUint64 || seq != previous+1 || seq > last || string(r[4]) != "1" {
			return nil, ErrRejected
		}
		row := durableaudit.EventRow{Binding: durableaudit.Binding{Environment: c.binding.Environment, Account: string(c.binding.Account[:])}, Sequence: seq, EventID: id, Contract: 1, Canonical: canonical, RecordBytes: uint32(size)}
		record, e := durableaudit.Parse(canonical)
		if e != nil || record.Binding != row.Binding || record.Sequence != seq || record.EventID != id || len(canonical) != int(size) {
			return nil, ErrRejected
		}
		result = append(result, row)
		previous = seq
	}
	return result, nil
}
