// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"io"
)

func (p *pgxDatabase) read(ctx context.Context, v ReadRequest, out io.Writer) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if !databaseStateCatalogAdmitted() || !p.plan.service || p.plan.administrator || !serviceSQLAllowed(ctx) || !p.locked || p.failed || !validReadRequest(v) || string(v.Binding.Account[:]) != p.plan.values.AccountID || p.transactions == nil {
		return ErrAdmission
	}
	return p.transactions.runRead(ctx, v, out)
}
func (f *databaseTransactions) runRead(ctx context.Context, v ReadRequest, out io.Writer) error {
	if f == nil || f.guard == nil || !f.guard.plan.service || f.guard.plan.administrator || out == nil || !validReadRequest(v) {
		return ErrAdmission
	}
	if f.failed || !f.bound || f.binding != v.Binding || f.outer == nil || f.outer.control == nil || (v.Action == BeginRead || v.Action == BeginEndpoint) && f.readPhase != 0 || v.Action == LoadRead && f.readPhase != BeginRead || v.Action == LoadEndpoint && f.readPhase != BeginEndpoint || v.Action == CompleteEndpoint && f.readPhase != LoadEndpoint || v.Action == CompleteRead && f.readPhase != LoadRead || v.Action == AbortRead && f.readPhase == 0 {
		f.failed = true
		return WriteReadResult(out, ReadResult{Action: v.Action, Code: ReadRejected})
	}
	p := f.outer
	var outcome statecontrol.Outcome
	var e error
	var state statecontrol.HydratedState
	code := ReadStaged
	switch v.Action {
	case BeginEndpoint:
		outcome, e = p.control.BeginEndpoint()
	case LoadEndpoint:
		state, outcome, e = p.control.LoadEndpoint(v.Time)
	case CompleteEndpoint:
		code = ReadCommitted
		outcome, e = p.control.CompleteEndpoint()
	case BeginRead:
		outcome, e = p.control.BeginRead()
	case LoadRead:
		state, outcome, e = p.control.LoadRead(v.Time)
	case CompleteRead:
		code = ReadCommitted
		outcome, e = p.control.CompleteRead(*v.Record)
	case AbortRead:
		code = ReadAborted
		outcome, e = p.control.AbortRead()
	}
	if outcome.Commit == statecontrol.RolledBack {
		f.readPhase = 0
	}
	if e == nil {
		switch v.Action {
		case BeginRead, LoadRead, BeginEndpoint, LoadEndpoint:
			f.readPhase = v.Action
		case CompleteRead, AbortRead, CompleteEndpoint:
			f.readPhase = 0
		}
	}
	result := ReadResult{Action: v.Action, Code: code, Commit: outcome.Commit}
	if e != nil {
		f.failed = true
		switch outcome.Commit {
		case statecontrol.Committed:
			result.Code = ReadUnusable
		case statecontrol.CommitUnknown:
			result.Code = ReadUnknown
		default:
			if e == statecontrol.ErrCleanup || e == statecontrol.ErrUnusable || e == statecontrol.ErrCommitUnknown {
				result.Code = ReadCleanup
			} else {
				result.Code = ReadRejected
			}
		}
		f.uncertain = result.Code == ReadUnusable || result.Code == ReadUnknown || result.Code == ReadCleanup
	}
	if p.failed || !liveTransactionOriginal(ctx, f.guard.currentCeiling()) || !f.guard.credentials() {
		f.failed, f.uncertain = true, true
		switch outcome.Commit {
		case statecontrol.Committed:
			result.Code = ReadUnusable
		case statecontrol.CommitUnknown:
			result.Code = ReadUnknown
		default:
			result.Code = ReadCleanup
		}
	}
	if WriteReadResult(out, result) != nil {
		f.failed, f.uncertain = true, true
		return ErrAdmission
	}
	if result.Code == ReadStaged && (v.Action == LoadRead || v.Action == LoadEndpoint) {
		if writeHydratedState(out, &state) != nil {
			f.failed, f.uncertain = true, true
			return ErrAdmission
		}
	}
	return nil
}
