// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"io"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func (p *pgxDatabase) fresh(ctx context.Context, v FreshRequest, out io.Writer) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if !databaseStateCatalogAdmitted() || !p.locked || p.failed || !p.plan.administrator || !validFreshRequest(v) || string(v.Binding.Account[:]) != p.plan.values.AccountID || p.transactions == nil {
		return ErrAdmission
	}
	return p.transactions.runFresh(ctx, v, out)
}

func (f *databaseTransactions) runFresh(ctx context.Context, v FreshRequest, out io.Writer) error {
	if f == nil || f.guard == nil || !f.guard.plan.administrator || out == nil || !validFreshRequest(v) {
		return ErrAdmission
	}
	if f.failed || !f.registered || !f.bound || f.binding != v.Binding || v.Action == BeginFresh && (v.Key != f.registration || f.freshPhase != 0) || v.Action == PrepareFresh && f.freshPhase != BeginFresh || v.Action == CommitFresh && f.freshPhase != PrepareFresh || v.Action == AbortFresh && f.freshPhase == 0 {
		f.failed = true
		return WriteFreshResult(out, FreshResult{Action: v.Action, Code: FreshRejected})
	}
	if f.outer == nil {
		f.outer = &transactionDatabase{} // Own every partial connection before dial.
		if f.outer.open(ctx, f.guard.plan, v.Binding) != nil {
			f.failed, f.uncertain = true, true
			return WriteFreshResult(out, FreshResult{Action: v.Action, Code: FreshCleanup})
		}
	}
	p := f.outer
	var outcome statecontrol.Outcome
	var e error
	var state statecontrol.HydratedState
	code := FreshStaged
	switch v.Action {
	case BeginFresh:
		outcome, e = p.control.BeginFresh(v.Key)
	case PrepareFresh:
		outcome, e = p.control.PrepareFresh(*v.State)
	case CommitFresh:
		code = FreshCommitted
		state, outcome, e = p.control.CommitFresh(v.Time)
	case AbortFresh:
		code = FreshAborted
		outcome, e = p.control.AbortFresh()
	default:
		return ErrAdmission
	}
	result := FreshResult{Action: v.Action, Code: code, Commit: outcome.Commit}
	if outcome.Commit == statecontrol.RolledBack {
		// A failed phase may already have positively aborted its original
		// transaction. Preserve that knowledge rather than attempting it again.
		f.freshPhase = 0
		f.registered = false
	}
	if e == nil {
		// Root the actual open phase before any final guard or output can fail.
		switch v.Action {
		case BeginFresh, PrepareFresh:
			f.freshPhase = v.Action
		case CommitFresh, AbortFresh:
			f.freshPhase = 0
			f.registered = false
		}
	}
	if e != nil {
		f.failed = true
		result.Code = freshFailure(outcome, e)
		f.uncertain = result.Code == FreshUnknown || result.Code == FreshCleanup || result.Code == FreshUnusable
	}
	if p.failed || !liveTransactionOriginal(ctx, f.guard.currentCeiling()) || !f.guard.credentials() {
		f.failed, f.uncertain = true, true
		result.Code = freshFailure(outcome, statecontrol.ErrCleanup)
	}
	if !validFreshResult(result) || WriteFreshResult(out, result) != nil {
		f.failed, f.uncertain = true, true
		return ErrAdmission
	}
	if result.Code == FreshCommitted {
		if writeHydratedState(out, &state) != nil {
			f.failed, f.uncertain = true, true
			return ErrAdmission
		}
	}
	return nil
}

func freshFailure(out statecontrol.Outcome, e error) FreshCode {
	if out.Commit == statecontrol.CommitUnknown {
		return FreshUnknown
	}
	if out.Commit == statecontrol.Committed {
		return FreshUnusable
	}
	if e == statecontrol.ErrCleanup || e == statecontrol.ErrCommitUnknown || e == statecontrol.ErrUnusable {
		return FreshCleanup
	}
	return FreshRejected
}
