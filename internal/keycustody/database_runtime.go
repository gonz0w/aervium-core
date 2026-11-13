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
	if r.Code == databaseworker.ReadDenied && (q.Action == databaseworker.PlanMutation || q.Action == databaseworker.ProposeMutation) && r.Commit == statecontrol.NoCommitAttempt && statecontrol.ValidMutationError(r.ErrorCode) {
		return r, empty, nil
	}
	switch q.Action {
	case databaseworker.BeginRead, databaseworker.LoadRead, databaseworker.BeginEndpoint, databaseworker.LoadEndpoint, databaseworker.BeginIAM, databaseworker.LoadIAM, databaseworker.PlanMutation, databaseworker.ProposeMutation, databaseworker.PrepareMutation:
		if r.Code != databaseworker.ReadStaged || r.Commit != statecontrol.NoCommitAttempt {
			return failed()
		}
	case databaseworker.CompleteRead, databaseworker.CompleteEndpoint, databaseworker.CommitMutation:
		if r.Code != databaseworker.ReadCommitted || r.Commit != statecontrol.Committed {
			return failed()
		}
	case databaseworker.AbortRead:
		if r.Code != databaseworker.ReadAborted || r.Commit != statecontrol.RolledBack {
			return failed()
		}
	}
	if (q.Action == databaseworker.LoadRead || q.Action == databaseworker.LoadEndpoint || q.Action == databaseworker.LoadIAM) && (h.Control.Binding != q.Binding || h.Control.Watermark != q.Time) {
		return failed()
	}
	if q.Action == databaseworker.LoadIAM {
		b := q.Binding
		p.runtimeBinding = &b
	}
	return r, h, nil
}

type documentsChild interface {
	documents(context.Context, statecontrol.Binding, []statecontrol.DocumentQuery) ([]statecontrol.PublicDocument, error)
}

func (p *databaseProcess) documents(ctx context.Context, queries []statecontrol.DocumentQuery) ([]statecontrol.PublicDocument, error) {
	if p == nil || !databaseworker.DurableActivationAvailable() {
		return nil, errIdentityOwner
	}
	p.operation.Lock()
	defer p.operation.Unlock()
	if !p.ready || p.closed || p.installerOwner != nil || ctx == nil || ctx != p.ctx || ctx.Err() != nil || p.sources == nil || p.runtimeBinding == nil || !statecontrol.ValidDocumentQueries(queries) {
		return nil, errIdentityOwner
	}
	d, e := databaseAttemptDeadline(ctx, time.Now())
	child, ok := p.child.(documentsChild)
	if e != nil || !ok {
		return nil, errIdentityOwner
	}
	failed := func() ([]statecontrol.PublicDocument, error) {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return nil, errIdentityLifetimeShutdown
	}
	if p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failed()
	}
	docs, e := child.documents(ctx, *p.runtimeBinding, queries)
	if e != nil || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) || len(docs) != len(queries) {
		return failed()
	}
	for i, v := range docs {
		if v.Query != queries[i] {
			return failed()
		}
	}
	return docs, nil
}
