// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"time"
)

type readChild interface {
	read(context.Context, databaseworker.ReadRequest) (databaseworker.ReadResult, statecontrol.HydratedState, error)
}

func (p *databaseProcess) read(ctx context.Context, q databaseworker.ReadRequest) (databaseworker.ReadResult, statecontrol.HydratedState, error) {
	empty := statecontrol.HydratedState{}
	if p == nil || !databaseworker.DurableActivationAvailable() {
		return databaseworker.ReadResult{}, empty, errIdentityOwner
	}
	p.operation.Lock()
	defer p.operation.Unlock()
	if !p.ready || p.closed || p.installerOwner != nil || ctx != p.ctx || ctx == nil || ctx.Err() != nil || p.sources == nil {
		return databaseworker.ReadResult{}, empty, errIdentityOwner
	}
	d, e := databaseAttemptDeadline(ctx, time.Now())
	child, ok := p.child.(readChild)
	if e != nil || !ok {
		return databaseworker.ReadResult{}, empty, errIdentityOwner
	}
	failed := func() (databaseworker.ReadResult, statecontrol.HydratedState, error) {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return databaseworker.ReadResult{}, empty, errIdentityLifetimeShutdown
	}
	if p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failed()
	}
	r, h, e := child.read(ctx, q)
	if e != nil || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) || r.Action != q.Action {
		return failed()
	}
	if r.Code == databaseworker.ReadUnknown || r.Code == databaseworker.ReadCleanup || r.Code == databaseworker.ReadUnusable {
		return failed()
	}
	switch q.Action {
	case databaseworker.BeginRead, databaseworker.LoadRead, databaseworker.BeginEndpoint, databaseworker.LoadEndpoint:
		if r.Code != databaseworker.ReadStaged || r.Commit != statecontrol.NoCommitAttempt {
			return failed()
		}
	case databaseworker.CompleteRead, databaseworker.CompleteEndpoint:
		if r.Code != databaseworker.ReadCommitted || r.Commit != statecontrol.Committed {
			return failed()
		}
	case databaseworker.AbortRead:
		if r.Code != databaseworker.ReadAborted || r.Commit != statecontrol.RolledBack {
			return failed()
		}
	}
	if (q.Action == databaseworker.LoadRead || q.Action == databaseworker.LoadEndpoint) && (h.Control.Binding != q.Binding || h.Control.Watermark != q.Time) {
		return failed()
	}
	return r, h, nil
}
