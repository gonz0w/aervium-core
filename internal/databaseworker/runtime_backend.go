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
	phase := f.readPhase
	validPhase := false
	switch v.Action {
	case BeginRead, BeginEndpoint, BeginIAM:
		validPhase = phase == 0
	case LoadRead:
		validPhase = phase == BeginRead
	case LoadEndpoint:
		validPhase = phase == BeginEndpoint
	case LoadIAM:
		validPhase = phase == BeginIAM
	case ReadDocuments, PlanMutation:
		validPhase = phase == LoadIAM
	case ProposeMutation:
		validPhase = phase == PlanMutation
	case PrepareMutation:
		validPhase = phase == PlanMutation || phase == ProposeMutation
	case CommitMutation:
		validPhase = phase == PrepareMutation
	case CompleteRead:
		validPhase = phase == LoadRead || phase == LoadIAM || phase == PlanMutation || phase == ProposeMutation
	case CompleteEndpoint:
		validPhase = phase == LoadEndpoint
	case AbortRead:
		validPhase = phase != 0
	}
	if f.failed || !f.bound || f.binding != v.Binding || f.outer == nil || f.outer.control == nil || !validPhase || v.Action == PrepareMutation && f.readSeal && !f.readReserved {
		f.failed = true
		return WriteReadResult(out, ReadResult{Action: v.Action, Code: ReadRejected})
	}

	p := f.outer
	var outcome statecontrol.Outcome
	var e error
	var state statecontrol.HydratedState
	var documents []statecontrol.PublicDocument
	code := ReadStaged
	switch v.Action {
	case BeginIAM:
		outcome, e = p.control.BeginIAM(v.IAMAction)
	case LoadIAM:
		state, outcome, e = p.control.LoadIAM(v.Time)
	case ReadDocuments:
		documents, outcome, e = p.control.ReadDocuments(v.Documents)
	case PlanMutation:
		outcome, e = p.control.PlanMutation(*v.Mutation)
	case ProposeMutation:
		outcome, e = p.control.ProposeMutation(*v.Proposal)
	case PrepareMutation:
		outcome, e = p.control.PrepareMutation(*v.Completion)
	case CommitMutation:
		code = ReadCommitted
		outcome, e = p.control.CommitMutation(*v.Completion)
	case BeginEndpoint:
		outcome, e = p.control.BeginEndpoint()
	case LoadEndpoint:
		state, outcome, e = p.control.LoadEndpoint(v.Time)
	case CompleteEndpoint:
		code = ReadCommitted
		outcome, e = p.control.CompleteEndpoint(v.Time)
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
		case BeginRead, LoadRead, BeginEndpoint, LoadEndpoint, BeginIAM, LoadIAM, PlanMutation, ProposeMutation, PrepareMutation:
			f.readPhase = v.Action
		case CompleteRead, AbortRead, CompleteEndpoint, CommitMutation:
			f.readPhase = 0
		}
	}
	result := ReadResult{Action: v.Action, Code: code, Commit: outcome.Commit}
	if denied, ok := e.(*statecontrol.MutationError); ok && outcome.Commit == statecontrol.NoCommitAttempt && (v.Action == PlanMutation || v.Action == ProposeMutation) {
		result.Code = ReadDenied
		result.ErrorCode = denied.Code
		e = nil
	}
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
	if result.Code == ReadStaged && (v.Action == BeginIAM || v.Action == BeginRead || v.Action == BeginEndpoint) {
		f.readKey = [16]byte{}
		f.readSeal, f.readReserved = false, false
	}
	if result.Code == ReadStaged && v.Action == LoadIAM {
		f.readKey = state.Control.ActiveKey.ID
	}
	if result.Code == ReadStaged && v.Action == ProposeMutation {
		f.readSeal = len(v.Proposal.PublicID) == 20
		f.readReserved = false
	}
	if result.Code == ReadStaged && v.Action == ReadDocuments {
		if WritePublicDocuments(out, documents) != nil {
			f.failed, f.uncertain = true, true
			return ErrAdmission
		}
	}
	if result.Code == ReadStaged && (v.Action == LoadRead || v.Action == LoadEndpoint || v.Action == LoadIAM) {
		if writeHydratedState(out, &state) != nil {
			f.failed, f.uncertain = true, true
			return ErrAdmission
		}
	}
	return nil
}
