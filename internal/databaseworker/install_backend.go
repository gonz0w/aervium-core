// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"io"
)

// Exactly one original auxiliary installation session; never guard borrowing,
// background DDL, a fifth connection, caller SQL or a reusable phase proof.
type databaseInstallation struct {
	guard      *pgxDatabase
	connection *transactionDatabase
	control    *statecontrol.SchemaInstaller
	uncertain  bool
	ctx        context.Context
}

func (p *pgxDatabase) install(ctx context.Context, out io.Writer) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if !databaseStateCatalogAdmitted() || !p.plan.install || !p.plan.administrator || p.plan.service || !p.locked || p.failed || p.installation != nil || out == nil || !liveTransactionContext(ctx, p.currentCeiling()) || len(compiledCatalogExpected()) == 0 {
		return ErrAdmission
	}
	f := &databaseInstallation{guard: p, connection: &transactionDatabase{}, ctx: ctx}
	p.installation = f
	if f.connection.openWithin(ctx, p.lifetime, p.plan, statecontrol.Binding{}) != nil || f.connection.base == nil || f.connection.base.conn == nil {
		f.uncertain = true
		return ErrCleanup
	}
	f.control = statecontrol.NewSchemaInstaller(ctx, f.connection.base.conn, p.plan.values.Database.Name)
	result := executeSchemaInstall(f)
	if result.Code == TransactionUnknown || result.Code == TransactionCleanup || result.Code == TransactionUnusable {
		f.uncertain = true
	}
	if f.close(ctx) != nil {
		result = InstallResult{Code: TransactionCleanup, Commit: result.Commit}
		if result.Commit == statecontrol.Committed {
			result.Code = TransactionUnusable
		}
	}
	return WriteInstallResult(out, result)
}

// Fixed stage ordering, with no exported callbacks/admission inputs. The concrete
// implementation owns both the exact SQL adapter and actual same-session mapper.
type schemaInstallSteps interface {
	prepare() (statecontrol.Outcome, error)
	verify() error
	commit() (statecontrol.Outcome, error)
	abort() (statecontrol.Outcome, error)
}

func executeSchemaInstall(s schemaInstallSteps) InstallResult {
	out, e := s.prepare()
	if e != nil {
		return schemaInstallClassification(out, e)
	}
	if out.Commit != statecontrol.NoCommitAttempt {
		return InstallResult{TransactionCleanup, statecontrol.NoCommitAttempt}
	}
	if e = s.verify(); e != nil {
		out, e = s.abort()
		if e == nil && out.Commit == statecontrol.RolledBack {
			return InstallResult{TransactionRejected, statecontrol.RolledBack}
		}
		return schemaInstallClassification(out, e)
	}
	out, e = s.commit()
	return schemaInstallClassification(out, e)
}
func schemaInstallClassification(out statecontrol.Outcome, e error) InstallResult {
	if e == nil && out.Commit == statecontrol.Committed {
		return InstallResult{TransactionOK, out.Commit}
	}
	if out.Commit == statecontrol.Committed {
		return InstallResult{TransactionUnusable, out.Commit}
	}
	if out.Commit == statecontrol.CommitUnknown {
		return InstallResult{TransactionUnknown, out.Commit}
	}
	if e == statecontrol.ErrCleanup || e == statecontrol.ErrUnusable || e == statecontrol.ErrCommitUnknown || e == nil {
		return InstallResult{TransactionCleanup, out.Commit}
	}
	return InstallResult{TransactionRejected, out.Commit}
}
func (f *databaseInstallation) prepare() (statecontrol.Outcome, error) { return f.control.Prepare() }
func (f *databaseInstallation) commit() (statecontrol.Outcome, error)  { return f.control.Commit() }
func (f *databaseInstallation) abort() (statecontrol.Outcome, error)   { return f.control.Abort() }
func (f *databaseInstallation) verify() error {
	p := f.guard
	ctx := f.ctx
	session := &catalogSession{connection: f.connection, ctx: ctx, peer: p.role(), target: p.plan.values.Database.Name}
	observed, e := catalogscope.ObserveInstalled(ctx, p.role(), session)
	if e != nil || session.failed || session.current != nil || session.index != 36 || catalogscope.CompareFull(compiledCatalogExpected(), observed.Bytes) != nil || !f.connection.catalogLive(ctx) || !f.connection.catalogComplete() {
		return ErrAdmission
	}
	return nil
}
func (f *databaseInstallation) close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if f.connection != nil && f.connection.close(ctx) != nil {
		f.uncertain = true
	}
	if f.uncertain {
		return ErrCleanup
	}
	return nil
}
