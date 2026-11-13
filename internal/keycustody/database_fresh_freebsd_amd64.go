// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func (p *nativeDatabaseChild) fresh(ctx context.Context, q databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error) {
	empty := statecontrol.HydratedState{}
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || p.sources == nil {
		return databaseworker.FreshResult{}, empty, errIdentityOwner
	}
	d, e := databaseFreshDeadline(ctx, q.Action, time.Now())
	if e != nil {
		return databaseworker.FreshResult{}, empty, e
	}
	p.attemptDeadline = d
	if p.sources.revalidate() != nil || p.noPrefetch() != nil || p.deadlines(ctx) != nil {
		return databaseworker.FreshResult{}, empty, errIdentityOwner
	}
	next, ok := reserveDatabaseTransaction(p.checks)
	if !ok {
		return databaseworker.FreshResult{}, empty, errIdentityOwner
	}
	p.checks = next
	if databaseworker.WriteFreshRequest(p.pipes[1].file, q) != nil {
		p.uncertain = true
		return databaseworker.FreshResult{}, empty, errIdentityLifetimeShutdown
	}
	r, e := databaseworker.ReadFreshResult(p.pipes[2].file, q.Action)
	if e != nil {
		p.uncertain = true
		return databaseworker.FreshResult{}, empty, errIdentityLifetimeShutdown
	}
	var state statecontrol.HydratedState
	if r.Code == databaseworker.FreshCommitted {
		state, e = databaseworker.ReadHydratedState(p.pipes[2].file)
		if e != nil {
			p.uncertain = true
			return databaseworker.FreshResult{}, empty, errIdentityLifetimeShutdown
		}
	}
	guard, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil || guard != databaseworker.Checked || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || p.noPrefetch() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		p.uncertain = true
		return databaseworker.FreshResult{}, empty, errIdentityLifetimeShutdown
	}
	if r.Code == databaseworker.FreshUnknown || r.Code == databaseworker.FreshCleanup || r.Code == databaseworker.FreshUnusable {
		p.uncertain = true
	}
	return r, state, nil
}
