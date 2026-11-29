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
	if r.Code == databaseworker.ReadStaged && (q.Action == databaseworker.LoadRead || q.Action == databaseworker.LoadEndpoint || q.Action == databaseworker.LoadIAM) {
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

func (p *nativeDatabaseChild) documents(ctx context.Context, binding statecontrol.Binding, queries []statecontrol.DocumentQuery) ([]statecontrol.PublicDocument, error) {
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || p.sources == nil {
		return nil, errIdentityOwner
	}
	d, e := databaseAttemptDeadline(ctx, time.Now())
	if e != nil {
		return nil, e
	}
	p.attemptDeadline = d
	failed := func() ([]statecontrol.PublicDocument, error) {
		p.uncertain = true
		return nil, errIdentityLifetimeShutdown
	}
	if p.sources.revalidate() != nil || p.noPrefetch() != nil || p.deadlines(ctx) != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failed()
	}
	next, ok := reserveDatabaseTransaction(p.checks)
	if !ok {
		return failed()
	}
	p.checks = next
	if databaseworker.WriteReadRequest(p.pipes[1].file, databaseworker.ReadRequest{Action: databaseworker.ReadDocuments, Binding: binding, Documents: queries}) != nil {
		return failed()
	}
	r, e := databaseworker.ReadReadResult(p.pipes[2].file, databaseworker.ReadDocuments)
	if e != nil {
		return failed()
	}
	var docs []statecontrol.PublicDocument
	if r.Code == databaseworker.ReadStaged {
		docs, e = databaseworker.ReadPublicDocuments(p.pipes[2].file)
		if e != nil {
			return failed()
		}
	}
	guard, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil || guard != databaseworker.Checked || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || p.noPrefetch() != nil || !databaseAttemptLive(ctx, d, time.Now()) || r.Code != databaseworker.ReadStaged || r.Commit != statecontrol.NoCommitAttempt {
		return failed()
	}
	return docs, nil
}
