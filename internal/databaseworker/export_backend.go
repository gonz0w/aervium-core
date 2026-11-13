// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"io"
	"time"

	"github.com/gonz0w/aervium-core/internal/servicephase"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// One retained fourth connection, owned before its first dial and kept through
// service shutdown. No guard, bookkeeping connection or caller batch is borrowed.
type databaseExports struct {
	guard             *pgxDatabase
	connection        *transactionDatabase
	control           *statecontrol.ExportControl
	binding           statecontrol.Binding
	failed, uncertain bool
	pending           bool
	capturedEpoch     uint64
	capturedDeadline  time.Time
}

func (f *databaseExports) open(ctx context.Context, binding statecontrol.Binding) error {
	if f == nil || f.guard == nil || f.connection != nil || f.failed || !f.guard.plan.service || f.guard.plan.administrator || binding.Environment == ([16]byte{}) || string(binding.Account[:]) != f.guard.plan.values.AccountID {
		return ErrAdmission
	}
	phase := servicephase.From(ctx)
	if phase == nil {
		return ErrAdmission
	}
	state, _, _, ok := phase.Snapshot()
	if !ok || state != servicephase.Startup {
		return ErrAdmission
	}
	f.binding = binding
	f.connection = &transactionDatabase{} // Root the partial original before Connect.
	if f.connection.open(ctx, f.guard.plan, binding) != nil || f.connection.base == nil || f.connection.base.conn == nil || f.connection.failed {
		f.failed, f.uncertain = true, true
		return ErrAdmission
	}
	f.control = statecontrol.NewExporter(ctx, f.connection.base.conn, binding)
	return nil
}
func (p *pgxDatabase) export(ctx context.Context, v ExportRequest, out io.Writer) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if !databaseStateCatalogAdmitted() || !p.plan.service || p.plan.administrator || !serviceSQLAllowed(ctx) || !p.locked || p.failed || !validExportRequest(v) || p.exports == nil {
		return ErrAdmission
	}
	return p.exports.run(ctx, v, out)
}
func (f *databaseExports) run(ctx context.Context, v ExportRequest, out io.Writer) error {
	if f == nil || f.guard == nil || f.connection == nil || f.control == nil || out == nil || !validExportRequest(v) || v.Binding != f.binding || f.failed || f.uncertain {
		return ErrAdmission
	}
	phase := servicephase.From(ctx)
	if phase == nil {
		return ErrAdmission
	}
	state, epoch, deadline, live := phase.Snapshot()
	if !live || state != servicephase.Epoch || v.Action == CaptureExport && f.pending || v.Action == CheckpointExport && (!f.pending || epoch != f.capturedEpoch || !deadline.Equal(f.capturedDeadline) || !time.Now().Before(f.capturedDeadline)) {
		f.failed, f.uncertain = true, true
		return ErrAdmission
	}
	var outcome statecontrol.Outcome
	var batch statecontrol.ExportBatch
	var e error
	switch v.Action {
	case CaptureExport:
		batch, outcome, e = f.control.CaptureExport()
	case CheckpointExport:
		outcome, e = f.control.CheckpointExport()
	default:
		return ErrAdmission
	}
	r := ExportResult{Action: v.Action, Code: ExportCommitted, Commit: outcome.Commit}
	if e != nil {
		f.failed = true
		switch outcome.Commit {
		case statecontrol.Committed:
			r.Code = ExportUnusable
		case statecontrol.CommitUnknown:
			r.Code = ExportUnknown
		default:
			if e == statecontrol.ErrCleanup || e == statecontrol.ErrUnusable || e == statecontrol.ErrCommitUnknown {
				r.Code = ExportCleanup
			} else {
				r.Code = ExportRejected
			}
		}
	}
	if e == nil && outcome.Commit == statecontrol.Committed {
		if v.Action == CaptureExport && len(batch.Rows) > 0 {
			f.pending = true
			f.capturedEpoch = epoch
			f.capturedDeadline = deadline
		}
		if v.Action == CheckpointExport {
			f.pending = false
		}
	}
	if f.connection.failed || !liveTransactionOriginal(ctx, f.guard.currentCeiling()) || !f.guard.credentials() {
		f.failed, f.uncertain = true, true
		switch outcome.Commit {
		case statecontrol.Committed:
			r.Code = ExportUnusable
		case statecontrol.CommitUnknown:
			r.Code = ExportUnknown
		default:
			r.Code = ExportCleanup
		}
	}
	if r.Code == ExportUnknown || r.Code == ExportCleanup || r.Code == ExportUnusable {
		f.uncertain = true
	}
	if WriteExportResult(out, r) != nil {
		f.failed, f.uncertain = true, true
		return ErrAdmission
	}
	if r.Code == ExportCommitted && v.Action == CaptureExport {
		if WriteExportBatch(out, batch) != nil {
			f.failed, f.uncertain = true, true
			return ErrAdmission
		}
	}
	return nil
}
func (f *databaseExports) close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if f.uncertain || f.connection != nil && f.connection.close(ctx) != nil {
		return ErrCleanup
	}
	return nil
}
