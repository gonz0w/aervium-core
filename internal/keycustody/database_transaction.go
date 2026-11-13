// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type transactionChild interface {
	transaction(context.Context, databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error)
}

func reserveDatabaseTransaction(current int) (int, bool) {
	if current < 0 || current > databaseworker.MaxChecks-2 {
		return current, false
	}
	return current + 2, true
}
func databaseTransactionDeadline(ctx context.Context, action databaseworker.TransactionAction, now time.Time) (time.Time, error) {
	d, e := databaseAttemptDeadline(ctx, now)
	if e != nil {
		return time.Time{}, e
	}
	if action == databaseworker.LoadState {
		original, _ := ctx.Deadline()
		if original.After(now.Add(60 * time.Second)) {
			return time.Time{}, errIdentityOwner
		}
		return original, nil
	}
	return d, nil
}

// This is only the original fixed process's private command path. No caller
// supplies an accepted catalog, replacement source, credential, role or SQL.
func (p *databaseProcess) transaction(ctx context.Context, request databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	if p == nil || !databaseworker.DurableActivationAvailable() {
		return databaseworker.TransactionResult{}, statecontrol.HydratedState{}, errIdentityOwner
	}
	p.operation.Lock()
	defer p.operation.Unlock()
	return p.exchangeTransaction(ctx, request)
}

func (p *databaseProcess) exchangeTransaction(ctx context.Context, request databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	empty := statecontrol.HydratedState{}
	if p != nil && request.Action == databaseworker.InspectFresh && (p.installerOwner == nil || p.inspected != nil || p.freshFlow != nil) {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	if p != nil && p.installerOwner != nil && request.Action == databaseworker.RegisterFresh && (p.inspected == nil || *p.inspected != request.Binding || p.freshFlow != nil) {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	if p != nil && p.freshFlow != nil && request.Action == databaseworker.ReserveAttempt && (p.freshFlow.phase == databaseworker.PrepareFresh || p.freshFlow.done) {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	if p == nil || !p.ready || p.closed || ctx == nil || ctx != p.ctx || ctx.Err() != nil || p.sources == nil || p.sources.revalidate() != nil {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	d, e := databaseTransactionDeadline(ctx, request.Action, time.Now())
	if e != nil {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	child, ok := p.child.(transactionChild)
	if !ok {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	result, state, e := child.transaction(ctx, request)
	if e != nil || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		return databaseworker.TransactionResult{}, empty, errIdentityLifetimeShutdown
	}
	if result.Action != request.Action || result.Code != databaseworker.TransactionOK {
		if result.Code == databaseworker.TransactionUnknown || result.Code == databaseworker.TransactionCleanup || result.Code == databaseworker.TransactionUnusable {
			p.ready = false
			p.closeErr = errIdentityLifetimeShutdown
			return result, empty, errIdentityLifetimeShutdown
		}
		return result, empty, errIdentityOwner
	}
	if result.Commit != statecontrol.Committed || request.Action == databaseworker.DiscoverState && result.Binding.Account != request.Binding.Account || request.Action == databaseworker.AdvanceTime && result.Time != request.Time || request.Action == databaseworker.LoadState && state.Control.Binding != request.Binding {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		return databaseworker.TransactionResult{}, empty, errIdentityLifetimeShutdown
	}
	if request.Action == databaseworker.InspectFresh && p.installerOwner != nil {
		if p.inspected != nil || p.freshFlow != nil {
			return databaseworker.TransactionResult{}, empty, errIdentityOwner
		}
		binding := request.Binding
		p.inspected = &binding
	}
	if request.Action == databaseworker.RegisterFresh && p.installerOwner != nil {
		p.freshFlow = &databaseFreshFlow{binding: request.Binding, key: request.Key}
		p.inspected = nil
	}
	return result, state, nil
}
