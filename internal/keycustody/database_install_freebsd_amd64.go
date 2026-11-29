// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"time"
)

func (p *nativeDatabaseChild) install(ctx context.Context, d time.Time) (databaseworker.InstallResult, error) {
	if !p.ready || p.joined || p.uncertain || ctx != p.ctx || p.sources == nil {
		return databaseworker.InstallResult{}, errIdentityOwner
	}
	ceiling, ok := ctx.Deadline()
	if !ok || d.IsZero() || d.After(ceiling) || !time.Now().Before(d) || d.After(time.Now().Add(5*time.Second)) {
		return databaseworker.InstallResult{}, errIdentityOwner
	}
	p.attemptDeadline = d
	if p.sources.revalidate() != nil || p.noPrefetch() != nil || p.deadlines(ctx) != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return databaseworker.InstallResult{}, errIdentityOwner
	}
	next, ok := reserveDatabaseTransaction(p.checks)
	if !ok {
		return databaseworker.InstallResult{}, errIdentityOwner
	}
	p.checks = next
	if databaseworker.WriteInstallRequest(p.pipes[1].file, d) != nil {
		p.uncertain = true
		return databaseworker.InstallResult{}, errIdentityLifetimeShutdown
	}
	result, e := databaseworker.ReadInstallResult(p.pipes[2].file)
	if e != nil {
		p.uncertain = true
		return databaseworker.InstallResult{}, errIdentityLifetimeShutdown
	}
	guard, e := databaseworker.ReadResponse(p.pipes[2].file)
	if e != nil || guard != databaseworker.Checked || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || p.noPrefetch() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		p.uncertain = true
		return installationUnconfirmedResult(result), errIdentityLifetimeShutdown
	}
	if result.Code == databaseworker.TransactionUnknown || result.Code == databaseworker.TransactionCleanup || result.Code == databaseworker.TransactionUnusable {
		p.uncertain = true
	}
	return result, nil
}
