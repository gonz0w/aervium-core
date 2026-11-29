// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type databaseFreshFlow struct {
	binding statecontrol.Binding
	key     statecontrol.KeyLifetime
	phase   databaseworker.FreshAction
	done    bool
}

type freshChild interface {
	fresh(context.Context, databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error)
}

func databaseFreshDeadline(ctx context.Context, action databaseworker.FreshAction, now time.Time) (time.Time, error) {
	if action == databaseworker.BeginFresh || action == databaseworker.PrepareFresh {
		return databaseTransactionDeadline(ctx, databaseworker.LoadState, now)
	}
	if action != databaseworker.CommitFresh && action != databaseworker.AbortFresh {
		return time.Time{}, errIdentityOwner
	}
	return databaseAttemptDeadline(ctx, now)
}

func (p *databaseProcess) fresh(ctx context.Context, q databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error) {
	if p == nil || !databaseworker.DurableActivationAvailable() {
		return databaseworker.FreshResult{}, statecontrol.HydratedState{}, errIdentityOwner
	}
	p.operation.Lock()
	defer p.operation.Unlock()
	return p.exchangeFresh(ctx, q)
}

// The flow is rooted only by this same original installer's positively
// acknowledged registration. SQL rows, a new prefix or a caller flag cannot
// construct it. Every uncommitted stage stays owned through later failure.
func (p *databaseProcess) exchangeFresh(ctx context.Context, q databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error) {
	empty := statecontrol.HydratedState{}
	if p == nil || !p.ready || p.closed || p.installerOwner == nil || p.freshFlow == nil || p.freshFlow.done || ctx == nil || ctx != p.ctx || p.sources == nil {
		return databaseworker.FreshResult{}, empty, errIdentityOwner
	}
	f := p.freshFlow
	if f.binding != q.Binding || q.Action == databaseworker.BeginFresh && (f.phase != 0 || f.key != q.Key) || q.Action == databaseworker.PrepareFresh && f.phase != databaseworker.BeginFresh || q.Action == databaseworker.CommitFresh && f.phase != databaseworker.PrepareFresh || q.Action == databaseworker.AbortFresh && f.phase == 0 {
		return databaseworker.FreshResult{}, empty, errIdentityOwner
	}
	d, e := databaseFreshDeadline(ctx, q.Action, time.Now())
	if e != nil || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return p.failFreshExchange()
	}
	child, ok := p.child.(freshChild)
	if !ok {
		return databaseworker.FreshResult{}, empty, errIdentityOwner
	}
	r, state, e := child.fresh(ctx, q)
	if e != nil || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return p.failFreshExchange()
	}
	if r.Action == q.Action && r.Code == databaseworker.FreshRejected && r.Commit == statecontrol.RolledBack {
		f.done, f.phase = true, 0
		return r, empty, errIdentityOwner
	}
	want := databaseworker.FreshStaged
	commit := statecontrol.NoCommitAttempt
	if q.Action == databaseworker.CommitFresh {
		want, commit = databaseworker.FreshCommitted, statecontrol.Committed
	}
	if q.Action == databaseworker.AbortFresh {
		want, commit = databaseworker.FreshAborted, statecontrol.RolledBack
	}
	if r.Action != q.Action || r.Code != want || r.Commit != commit || q.Action == databaseworker.CommitFresh && state.Control.Binding != f.binding {
		return p.failFreshExchange()
	}
	if q.Action == databaseworker.CommitFresh || q.Action == databaseworker.AbortFresh {
		f.done = true
	} else {
		f.phase = q.Action
	}
	return r, state, nil
}

func (p *databaseProcess) failFreshExchange() (databaseworker.FreshResult, statecontrol.HydratedState, error) {
	p.ready = false
	p.closeErr = errIdentityLifetimeShutdown
	return databaseworker.FreshResult{}, statecontrol.HydratedState{}, errIdentityLifetimeShutdown
}
