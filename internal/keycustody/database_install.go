// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"time"
)

type schemaInstallChild interface {
	install(context.Context, time.Time) (databaseworker.InstallResult, error)
}

func newHeldSchemaInstallWorker(owner *installerStorageState) heldInstallerWorker {
	return &databaseProcess{installerOwner: owner, schemaInstall: true}
}
func (p *databaseProcess) install(ctx context.Context) (databaseworker.InstallResult, error) {
	if p == nil || !databaseworker.DurableActivationAvailable() {
		return databaseworker.InstallResult{}, errIdentityOwner
	}
	p.operation.Lock()
	defer p.operation.Unlock()
	return p.exchangeInstall(ctx)
}
func (p *databaseProcess) exchangeInstall(ctx context.Context) (databaseworker.InstallResult, error) {
	if p == nil || !p.schemaInstall || p.installEntered || p.installerOwner == nil || !p.ready || p.closed || ctx == nil || ctx != p.ctx || ctx.Err() != nil || p.sources == nil {
		return databaseworker.InstallResult{}, errIdentityOwner
	}
	p.installEntered = true // one attempt before sources or IPC; never repair/replay.
	d, e := databaseAttemptDeadline(ctx, time.Now())
	if e != nil || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		return databaseworker.InstallResult{}, errIdentityLifetimeShutdown
	}
	child, ok := p.child.(schemaInstallChild)
	if !ok {
		return databaseworker.InstallResult{}, errIdentityOwner
	}
	result, e := child.install(ctx, d)
	if e != nil || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		return installationUnconfirmedResult(result), errIdentityLifetimeShutdown
	}
	if result.Code == databaseworker.TransactionUnknown || result.Code == databaseworker.TransactionCleanup || result.Code == databaseworker.TransactionUnusable {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		return result, errIdentityLifetimeShutdown
	}
	if result.Code == databaseworker.TransactionRejected && (result.Commit == statecontrol.NoCommitAttempt || result.Commit == statecontrol.RolledBack) {
		return result, errIdentityOwner
	}
	if result.Code != databaseworker.TransactionOK || result.Commit != statecontrol.Committed {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		return result, errIdentityLifetimeShutdown

	}
	return result, nil
}

// A final source/pipe/cleanup failure cannot erase an already decoded original
// commit acknowledgement. It still invalidates ownership and prohibits release.
func installationUnconfirmedResult(v databaseworker.InstallResult) databaseworker.InstallResult {
	if (v.Code == databaseworker.TransactionOK || v.Code == databaseworker.TransactionUnusable) && v.Commit == statecontrol.Committed {
		return databaseworker.InstallResult{Code: databaseworker.TransactionUnusable, Commit: statecontrol.Committed}
	}
	if v.Code == databaseworker.TransactionRejected && (v.Commit == statecontrol.RolledBack || v.Commit == statecontrol.NoCommitAttempt) {
		return databaseworker.InstallResult{Code: databaseworker.TransactionCleanup, Commit: v.Commit}
	}
	if v.Code == databaseworker.TransactionCleanup && (v.Commit == statecontrol.RolledBack || v.Commit == statecontrol.NoCommitAttempt) {
		return v
	}
	return databaseworker.InstallResult{Code: databaseworker.TransactionUnknown, Commit: statecontrol.CommitUnknown}
}
