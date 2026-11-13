// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"encoding/binary"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
)

func (h *hydration) audit(ctx context.Context) error {
	rows, e := h.c.read(ctx, qAuditState, 'T')
	if e != nil || len(rows) != 1 || !h.c.bound(rows[0]) {
		return ErrRejected
	}
	r := rows[0]
	last, a := u64bytes(r[3])
	exported, b := u64bytes(r[4])
	records, c := decimal(r[5], 10000)
	size, d := decimal(r[6], 16777216)
	if !a || !b || !c || records > 10000 || !d || string(r[2]) != "1" {
		return ErrRejected
	}
	binding := durableaudit.Binding{Environment: h.c.binding.Environment, Account: string(h.c.binding.Account[:])}
	stream, e := durableaudit.NewStream(ctx, durableaudit.ExportState{Binding: binding, Contract: 1, LastSequence: last, ExportedThrough: exported, PendingRecords: uint32(records), PendingBytes: size})
	if e != nil {
		return ErrRejected
	}
	var sequence uint64
	for {
		var key [8]byte
		binary.BigEndian.PutUint64(key[:], sequence)
		rows, e = h.c.read(ctx, qAuditEvents, 'T', h.args(key[:])...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		for _, r = range rows {
			seq, a := u64bytes(r[2])
			id, b := id16(r[3])
			canonical, c := boundedBytes(r[5], 2048)
			n, d := decimal(r[6], 2048)
			if !h.c.bound(r) || !a || seq <= sequence || !b || !c || !d || n > 2048 || string(r[4]) != "1" {
				return ErrRejected
			}
			record, e := stream.AddEvent(durableaudit.EventRow{Binding: binding, Sequence: seq, EventID: id, Contract: 1, Canonical: canonical, RecordBytes: uint32(n)})
			if e != nil || !beforeOrEqual(UTC{Seconds: record.Time.Seconds, Nanoseconds: record.Time.Nanoseconds}, h.state.Control.Watermark) {
				return ErrRejected
			}
			for _, id := range []string{record.PrincipalID, record.ResourceID} {
				if id != "" {
					l, ok := h.objects[id]
					if !ok || l.kind > 2 {
						return ErrRejected
					}
				}
			}
			sequence = seq
		}
	}
	var after [16]byte
	for {
		rows, e = h.c.read(ctx, qAuditIDs, 'T', h.args(after[:])...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		for _, r = range rows {
			id, a := id16(r[2])
			if !h.c.bound(r) || !a || bytes.Compare(id[:], after[:]) <= 0 || stream.AddEventID(id) != nil {
				return ErrRejected
			}
			after = id
		}
	}
	summary, e := stream.Finish()
	if e != nil {
		return ErrRejected
	}
	h.state.Audit = summary
	return nil
}
