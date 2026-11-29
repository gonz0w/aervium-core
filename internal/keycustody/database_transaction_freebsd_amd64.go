// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func (p *nativeDatabaseChild) transaction(ctx context.Context, request databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	empty := statecontrol.HydratedState{}
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || p.sources == nil {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	d, e := databaseTransactionDeadline(ctx, request.Action, time.Now())
	if e != nil {
		return databaseworker.TransactionResult{}, empty, e
	}
	p.attemptDeadline = d // Frozen before original source/pipe preflight.
	if p.sources.revalidate() != nil || p.noPrefetch() != nil || p.deadlines(ctx) != nil {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	next, ok := reserveDatabaseTransaction(p.checks)
	if !ok {
		return databaseworker.TransactionResult{}, empty, errIdentityOwner
	}
	p.checks = next
	if databaseworker.WriteTransactionRequest(p.pipes[1].file, request) != nil {
		p.uncertain = true
		return databaseworker.TransactionResult{}, empty, errIdentityLifetimeShutdown
	}
	result, e := databaseworker.ReadTransactionResult(p.pipes[2].file, request.Action)
	if e != nil {
		p.uncertain = true
		return databaseworker.TransactionResult{}, empty, errIdentityLifetimeShutdown
	}
	var state statecontrol.HydratedState
	if result.Code == databaseworker.TransactionOK && request.Action == databaseworker.LoadState {
		state, e = databaseworker.ReadHydratedState(p.pipes[2].file)
		if e != nil {
			p.uncertain = true
			return databaseworker.TransactionResult{}, empty, errIdentityLifetimeShutdown
		}
	}
	guard, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil || guard != databaseworker.Checked || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || p.noPrefetch() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		p.uncertain = true
		return databaseworker.TransactionResult{}, empty, errIdentityLifetimeShutdown
	}
	if result.Code == databaseworker.TransactionUnknown || result.Code == databaseworker.TransactionCleanup || result.Code == databaseworker.TransactionUnusable {
		p.uncertain = true
	}
	return result, state, nil
}
