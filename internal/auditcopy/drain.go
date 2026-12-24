// SPDX-License-Identifier: BSD-3-Clause
package auditcopy

import (
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// DrainBatch describes a projected whole export, without retaining record data.
type DrainBatch struct {
	First, Last, Bytes uint64
}

// DrainPlan models a fixed pending suffix with no concurrent appends.
// ReadAfter and MutationAfter count completed batches, or -1 if even a
// drained backlog cannot accommodate the operation's sequence numbers.
type DrainPlan struct {
	Summary
	Bytes                    uint64
	ReadAfter, MutationAfter int
	Batches                  []DrainBatch
}

// PlanDrain treats the whole window as pending. It never creates files,
// releases capacity or supplies a checkpoint to the live exporter.
func (w Window) PlanDrain(copies []Copy) (DrainPlan, error) {
	if w.First == 0 || w.Last < w.First || w.Last-w.First >= statecontrol.MaxPendingRecords {
		return DrainPlan{}, durableaudit.ErrAudit
	}
	lines, counts, err := w.coverage(copies)
	if err != nil {
		return DrainPlan{}, err
	}
	pending := durableaudit.Summary{Records: w.Last, PendingRecords: uint64(len(lines))}
	for _, line := range lines {
		pending.PendingBytes += uint64(len(line))
	}
	if pending.PendingBytes > statecontrol.MaxPendingBytes {
		return DrainPlan{}, durableaudit.ErrAudit
	}
	plan := DrainPlan{Summary: counts, Bytes: pending.PendingBytes, ReadAfter: -1, MutationAfter: -1}
	for {
		if plan.ReadAfter < 0 && statecontrol.AuditCapacity(pending, 1) {
			plan.ReadAfter = len(plan.Batches)
		}
		if plan.MutationAfter < 0 && statecontrol.AuditCapacity(pending, 2) {
			plan.MutationAfter = len(plan.Batches)
		}
		if len(lines) == 0 {
			return plan, nil
		}
		batch := statecontrol.ExportBatch{Binding: w.Binding, LastSequence: w.Last, ExportedThrough: w.Last - pending.PendingRecords}
		for _, line := range lines[:min(len(lines), statecontrol.MaxExportRecords)] {
			row, _, err := decodeRow(line)
			if err != nil {
				return DrainPlan{}, durableaudit.ErrAudit
			}
			batch.Rows = append(batch.Rows, row)
		}
		batch.Rows, err = statecontrol.ExportPrefix(batch.Rows)
		if err != nil || len(batch.Rows) == 0 || batch.Validate() != nil {
			return DrainPlan{}, durableaudit.ErrAudit
		}
		step := DrainBatch{First: batch.ExportedThrough + 1, Last: batch.Rows[len(batch.Rows)-1].Sequence}
		for _, row := range batch.Rows {
			step.Bytes += uint64(row.RecordBytes)
		}
		plan.Batches = append(plan.Batches, step)
		pending.PendingBytes -= step.Bytes
		pending.PendingRecords -= uint64(len(batch.Rows))
		lines = lines[len(batch.Rows):]
	}
}
