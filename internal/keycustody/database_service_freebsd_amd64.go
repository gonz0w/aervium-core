// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/servicephase"
)

func (p *nativeDatabaseChild) service(ctx context.Context, q databaseworker.ServiceCommand, bound time.Time) error {
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || servicephase.From(ctx) == nil || !databaseAttemptLive(ctx, bound, time.Now()) || bound.After(time.Now().Add(5*time.Second)) || p.sources == nil || p.sources.revalidate() != nil || p.noPrefetch() != nil {
		return errIdentityLifetimeShutdown
	}
	p.attemptDeadline = bound
	if p.deadlines(ctx) != nil {
		return errIdentityLifetimeShutdown
	}
	if databaseworker.WriteServiceCommand(p.pipes[1].file, q) != nil || databaseworker.ReadServiceResponse(p.pipes[2].file, q.Action) != nil || !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) {
		p.uncertain = true
		return errIdentityLifetimeShutdown
	}
	if q.Action == databaseworker.BeginServiceEpoch {
		p.checks = 0 // Only after the same child's positive new-epoch acknowledgement.
	}
	return nil
}

func (p *nativeDatabaseChild) idleService(ctx context.Context) error {
	phase := servicephase.From(ctx)
	if ctx != p.ctx || phase == nil || p.uncertain || !p.ready || p.joined {
		return errIdentityLifetimeShutdown
	}
	state, _, _, live := phase.Snapshot()
	if !live || state != servicephase.Idle || !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) || p.noPrefetch() != nil {
		return errIdentityLifetimeShutdown
	}
	// No outstanding exchange can cross this boundary. The original diagnostic
	// reader remains owned; a startup timeout must not kill a promoted service.
	if p.pipes[1].file.SetWriteDeadline(time.Time{}) != nil || p.pipes[2].file.SetReadDeadline(time.Time{}) != nil || p.pipes[4].file.SetReadDeadline(time.Time{}) != nil || !databaseAttemptLive(ctx, p.attemptDeadline, time.Now()) {
		p.uncertain = true
		return errIdentityLifetimeShutdown
	}
	return nil
}
