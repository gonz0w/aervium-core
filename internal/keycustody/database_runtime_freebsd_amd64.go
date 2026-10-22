// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"time"
)

func (p *nativeDatabaseChild) read(ctx context.Context, q databaseworker.ReadRequest) (databaseworker.ReadResult, statecontrol.HydratedState, error) {
	empty := statecontrol.HydratedState{}
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || p.sources == nil {
		return databaseworker.ReadResult{}, empty, errIdentityOwner
	}
	d, e := databaseAttemptDeadline(ctx, time.Now())
	if e != nil {
		return databaseworker.ReadResult{}, empty, e
	}
	p.attemptDeadline = d
	failure := func() (databaseworker.ReadResult, statecontrol.HydratedState, error) {
		p.uncertain = true
		return databaseworker.ReadResult{}, empty, errIdentityLifetimeShutdown
	}
	if p.sources.revalidate() != nil || p.noPrefetch() != nil || p.deadlines(ctx) != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failure()
	}
	next, ok := reserveDatabaseTransaction(p.checks)
	if !ok {
		return failure()
	}
	p.checks = next
	if databaseworker.WriteReadRequest(p.pipes[1].file, q) != nil {
		return failure()
	}
	r, e := databaseworker.ReadReadResult(p.pipes[2].file, q.Action)
	if e != nil {
		return failure()
	}
	h := empty
	if r.Code == databaseworker.ReadStaged && (q.Action == databaseworker.LoadRead || q.Action == databaseworker.LoadEndpoint) {
		h, e = databaseworker.ReadHydratedState(p.pipes[2].file)
		if e != nil {
			return failure()
		}
	}
	guard, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil || guard != databaseworker.Checked || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || p.noPrefetch() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failure()
	}
	if r.Code == databaseworker.ReadUnknown || r.Code == databaseworker.ReadCleanup || r.Code == databaseworker.ReadUnusable {
		p.uncertain = true
	}
	return r, h, nil
}
