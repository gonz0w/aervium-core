// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"io"
	"strconv"
	"time"

	"github.com/gonz0w/aervium-core/internal/servicephase"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
)

// The reviewed source inventory still has native_catalog_baseline:null. No IPC
// field, detached hydration result or test seam may turn this into admission.
// Complete installed native catalog qualification must replace this unavailable
// compiled gate before the transaction route can execute in an installed child.
func databaseStateCatalogAdmitted() bool { return false }

// DurableActivationAvailable currently reports the compiled null native gate.
// It is not a portable proof of the other custody/storage/runtime requirements.
func DurableActivationAvailable() bool { return databaseStateCatalogAdmitted() }

type transactionDatabase struct {
	base     *pgxDatabase
	wire     *transactionFrames
	control  *statecontrol.Control
	failed   bool
	frontend bool
}
type databaseTransactions struct {
	guard                    *pgxDatabase
	outer, bookkeeping       *transactionDatabase
	binding                  statecontrol.Binding
	bound, failed, uncertain bool
	registered               bool
	registration             statecontrol.KeyLifetime
	freshPhase               FreshAction
	readPhase                ReadAction
	readKey                  [16]byte
	readSeal, readReserved   bool
	inspected                bool // Same original acknowledged pre-key inspection only.
}

// The tracer selects only compiled statement profiles before sending. It never
// logs arguments or supplies custody, authorization or a successful SQL result.
type transactionTracer struct{ owner *transactionDatabase }

func (t transactionTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	p := t.owner
	if p == nil || p.base == nil || p.wire == nil || !p.base.credentials() || !liveTransactionContext(ctx, p.base.currentCeiling()) || p.base.transport == nil || !p.base.transport.begin(ctx) {
		if p != nil && p.wire != nil {
			p.wire.reject()
			p.failed = true
		}
		return rejectedTransactionContext(ctx)
	}
	profile, ok := transactionStatement(data.SQL)
	if p.base.catalog != nil || !ok {
		status := byte('I')
		if p.base.conn != nil {
			status = p.base.conn.PgConn().TxStatus()
		}
		if candidate, found := catalogStatement(data.SQL, status); found {
			profile, ok = candidate, true
		}
	}
	if !ok || !p.base.transport.prepareTransaction(profile) {
		p.wire.reject()
		p.failed = true
		return rejectedTransactionContext(ctx)
	}
	return ctx
}
func rejectedTransactionContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	work, cancel := context.WithCancel(ctx)
	cancel()
	return work
}
func (t transactionTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	p := t.owner
	if p == nil || p.base == nil || p.wire == nil {
		return
	}
	if !p.wire.complete() || !liveTransactionContext(ctx, p.base.currentCeiling()) || !p.base.credentials() || p.base.transport == nil || !p.base.transport.idle() {
		p.failed = true
	}
}

func liveTransactionContext(ctx context.Context, ceiling time.Time) bool {
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(ceiling) {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d) && !d.After(ceiling) && !d.After(time.Now().Add(5*time.Second))
}
func transactionStatement(sql string) (transactionProjection, bool) {
	if sql == databaseIdentitySQL || sql == databaseInstallerIdentitySQL {
		return transactionProjection{columns: []transactionColumn{{name: "ok", oid: 16, width: 1}}, rows: 1, tag: "SELECT", status: 'I'}, true
	}
	p, ok := statecontrol.SchemaInstallProjection(sql)
	if !ok {
		p, ok = statecontrol.ProjectionForStatement(sql)
	}
	if !ok || len(p.TxStatuses) != 1 {
		return transactionProjection{}, false
	}
	value := transactionProjection{rows: p.MaxRows, tag: p.CommandTag, status: p.TxStatuses[0]}
	for _, c := range p.Columns {
		if c.Format != 0 {
			return transactionProjection{}, false
		}
		value.columns = append(value.columns, transactionColumn{name: c.Name, oid: c.OID, width: c.MaxBytes, nullable: c.Nullable})
	}
	return value, value.valid()
}

func (t *databaseTransport) prepareTransaction(profile transactionProjection) bool {
	if !t.transaction || t.frames == nil {
		return false
	}
	// pgx may have an original background prefetch inside raw.Read. Never wait
	// for it before writing the next query, nor reset accounting underneath it.
	// Refuse this attempt and retain the original connection instead.
	if !t.readMu.TryLock() {
		return false
	}
	defer t.readMu.Unlock()
	if !t.writeMu.TryLock() {
		return false
	}
	defer t.writeMu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	ceiling, live := t.currentCeiling()
	if t.closing || !live || ceiling.IsZero() || !time.Now().Before(ceiling) {
		return false
	}
	if !t.frames.prepare(profile) {
		return false
	}
	t.rx, t.tx = 0, 0
	return true
}

func (p *transactionDatabase) open(ctx context.Context, plan databasePlan, binding statecontrol.Binding) error {
	return p.openWithin(ctx, ctx, plan, binding)
}

// The owner context/env lease remains original even when a first connection is
// needed inside a shorter C13 observation. Dial/query work keeps that earlier
// attempt; it cannot extend either deadline or retain an already cancelled work
// context as the lifetime of a sustained connection.
func (p *transactionDatabase) openWithin(ctx, owner context.Context, plan databasePlan, binding statecontrol.Binding) error {
	if phase := servicephase.From(ctx); phase != nil {
		state, _, _, live := phase.Snapshot()
		if !live || state != servicephase.Startup {
			return ErrAdmission
		}
	}
	if p.base != nil || !backendPlanValid(plan) || ctx == nil || ctx.Err() != nil || owner == nil || owner.Err() != nil {
		return ErrAdmission
	}
	d, ok := owner.Deadline()
	workDeadline, workBound := ctx.Deadline()
	if !ok || !validDeadline(d) || !workBound || workDeadline.After(d) {
		return ErrAdmission
	}
	p.wire = &transactionFrames{}
	p.base = &pgxDatabase{plan: plan, lifetime: owner, deadline: d, transaction: true, transactionWire: p.wire, attempted: true}
	work, cancel, e := stepContext(ctx)
	if e != nil {
		return ErrAdmission
	}
	defer cancel()
	cfg, e := p.base.driverConfig(work)
	if e != nil {
		return ErrAdmission
	}
	cfg.Tracer = transactionTracer{owner: p}
	cfg.MaxProtocolMessageBodyLen = transactionBodyBytes
	cfg.BuildFrontend = transactionFrontend(p)
	p.base.conn, e = pgx.ConnectConfig(work, cfg)
	if e != nil || p.base.conn == nil || p.wire == nil || !p.wire.complete() || !p.base.credentials() || !liveTransactionContext(work, p.base.currentCeiling()) {
		return ErrAdmission
	}
	if !p.identity(work) || p.failed {
		return ErrAdmission
	}
	if binding.Environment == ([16]byte{}) {
		return nil
	}
	if plan.administrator {
		p.control = statecontrol.NewInstaller(ctx, p.base.conn, binding)
	} else {
		p.control = statecontrol.NewWriter(ctx, p.base.conn, binding)
	}
	return nil
}

func transactionUint(v uint64) string { return strconv.FormatUint(v, 10) }
func transactionFrontend(p *transactionDatabase) func(io.Reader, io.Writer) *pgproto3.Frontend {
	return func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		// The driver supplies its background reader here. Framing belongs below
		// that reader in the original transport, established by the sole dial.
		if p.frontend || p.base == nil || p.base.transport == nil || p.wire == nil || p.base.transport.frames != p.wire {
			r = &transactionFrames{}
		}
		p.frontend = true
		f := pgproto3.NewFrontend(r, w)
		f.SetMaxBodyLen(transactionBodyBytes)
		return f
	}
}

func (p *transactionDatabase) identity(ctx context.Context) bool {
	sql := databaseIdentitySQL
	args := []any{pgx.QueryExecModeSimpleProtocol, p.base.role(), "peer:" + p.base.plan.peer, p.base.plan.values.Database.Name, p.base.plan.administrator}
	if p.base.plan.administrator {
		sql = databaseInstallerIdentitySQL
		args = append(args, p.base.plan.values.Database.DataDir, p.base.plan.values.Database.SocketDir,
			transactionUint(p.base.plan.installer.SystemIdentifier), transactionUint(uint64(p.base.plan.values.Database.Port)))
	}
	rows, e := p.base.conn.Query(ctx, sql, args...)
	if rows == nil {
		return false
	}
	defer rows.Close()
	if e != nil {
		return false
	}
	fields := rows.FieldDescriptions()
	if len(fields) != 1 || fields[0].Name != "ok" || fields[0].DataTypeOID != 16 || fields[0].Format != 0 || !rows.Next() {
		return false
	}
	v := rows.RawValues()
	if len(v) != 1 || string(v[0]) != "t" || rows.Next() || rows.Err() != nil || rows.CommandTag().String() != "SELECT 1" || p.base.conn.PgConn().TxStatus() != 'I' {
		return false
	}
	return p.wire.complete() && liveTransactionContext(ctx, p.base.currentCeiling()) && !p.failed
}

func (p *transactionDatabase) close(ctx context.Context) error {
	if p == nil || p.base == nil {
		return nil
	}
	// No advisory unlock is borrowed from this session. The original guard is
	// released only after both auxiliary connections have positively joined.
	if p.base.close(ctx) != nil || p.failed {
		return ErrCleanup
	}
	return nil
}

// All partial connections are rooted in the original guard before Connect.
// There are at most three connections: guard, outer and shared bookkeeping.
// The fourth exporter/reconciliation slot is reserved, not allocated here.
func (p *pgxDatabase) transact(ctx context.Context, v TransactionRequest, out io.Writer) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if !serviceSQLAllowed(ctx) || !databaseStateCatalogAdmitted() || !p.locked || p.failed || !validTransaction(v) || string(v.Binding.Account[:]) != p.plan.values.AccountID || (v.Action == RegisterFresh || v.Action == InspectFresh) && !p.plan.administrator || v.Action == DiscoverState && p.plan.administrator {
		return ErrAdmission
	}
	if p.transactions == nil {
		p.transactions = &databaseTransactions{guard: p}
	}
	return p.transactions.run(ctx, v, out)
}

func (f *databaseTransactions) run(ctx context.Context, v TransactionRequest, out io.Writer) error {
	if f == nil || f.guard == nil || out == nil || !validTransaction(v) {
		return ErrAdmission
	}
	if f.failed || f.bound && f.binding != v.Binding {
		f.failed = true
		return WriteTransactionResult(out, TransactionResult{Action: v.Action, Code: TransactionRejected})
	}
	if (v.Action == InspectFresh && (!f.guard.plan.administrator || f.registered || f.inspected)) || (v.Action == RegisterFresh && (!f.guard.plan.administrator || !f.inspected)) {
		f.failed = true
		return WriteTransactionResult(out, TransactionResult{Action: v.Action, Code: TransactionRejected})
	}
	if f.readPhase != 0 && v.Action != AdvanceTime && !(v.Action == ReserveAttempt && f.readPhase == ProposeMutation && f.readSeal && !f.readReserved && v.Key.ID == f.readKey) {
		f.failed = true
		return WriteTransactionResult(out, TransactionResult{Action: v.Action, Code: TransactionRejected})
	}
	if f.freshPhase != 0 && v.Action != AdvanceTime && v.Action != ReserveAttempt {
		f.failed = true
		return WriteTransactionResult(out, TransactionResult{Action: v.Action, Code: TransactionRejected})
	}
	if f.freshPhase == PrepareFresh && v.Action == ReserveAttempt {
		f.failed = true
		return WriteTransactionResult(out, TransactionResult{Action: v.Action, Code: TransactionRejected})
	}
	if !f.bound && v.Action != DiscoverState {
		f.binding = v.Binding
		f.bound = true
	}
	selected := &f.bookkeeping
	if v.Action == LoadState || v.Action == DiscoverState {
		selected = &f.outer
	}
	if *selected == nil {
		*selected = &transactionDatabase{} // Own partial connection before its dial.
		if (*selected).open(ctx, f.guard.plan, v.Binding) != nil {
			f.failed, f.uncertain = true, true
			return WriteTransactionResult(out, TransactionResult{Action: v.Action, Code: TransactionCleanup})
		}
	}
	p := *selected
	// C13 may have prepared this original accounted connection for fresh
	// read-only observations before the first DML binding was known.
	if p.control == nil && v.Binding.Environment != ([16]byte{}) {
		if f.guard.plan.administrator {
			p.control = statecontrol.NewInstaller(ctx, p.base.conn, v.Binding)
		} else {
			p.control = statecontrol.NewWriter(ctx, p.base.conn, v.Binding)
		}
	}
	var outcome statecontrol.Outcome
	var e error
	result := TransactionResult{Action: v.Action, Code: TransactionOK}
	var state statecontrol.HydratedState
	switch v.Action {
	case InspectFresh:
		outcome, e = p.control.InspectFresh()
	case DiscoverState:
		result.Binding, outcome, e = statecontrol.DiscoverWriterBinding(ctx, p.base.conn, v.Binding.Account)
		if e == nil {
			f.binding = result.Binding
			f.bound = true
			p.control = statecontrol.NewWriter(ctx, p.base.conn, result.Binding)
		}
	case RegisterFresh:
		outcome, e = p.control.RegisterFresh(v.Key, v.Time)
	case AdvanceTime:
		result.Time, outcome, e = p.control.AdvanceTime(v.Time)
	case ReserveAttempt:
		result.Ordinal, outcome, e = p.control.ReserveAttempt(v.Key.ID)
	case LoadState:
		state, outcome, e = p.control.LoadState()
	default:
		return ErrAdmission
	}
	if e == nil && v.Action == DiscoverState && f.guard.plan.service {
		if f.guard.exports != nil {
			e = statecontrol.ErrCleanup
		} else {
			f.guard.exports = &databaseExports{guard: f.guard}
			if f.guard.exports.open(ctx, f.binding) != nil {
				e = statecontrol.ErrCleanup
			}
		}
	}
	result.Commit = outcome.Commit
	if e != nil {
		f.failed = true
		result.Time = statecontrol.UTC{}
		result.Ordinal = 0
		result.Binding = statecontrol.Binding{}
		switch e {
		case statecontrol.ErrCommitUnknown:
			result.Code = TransactionUnknown
			f.uncertain = true
		case statecontrol.ErrCleanup:
			result.Code = TransactionCleanup
			f.uncertain = true
		case statecontrol.ErrUnusable:
			result.Code = TransactionUnusable
			f.uncertain = true
		default:
			result.Code = TransactionRejected
		}
		// Outcome knowledge takes precedence over the failure's cleanup class.
		// A lost/late acknowledgement cannot be encoded as definite rejection.
		if result.Commit == statecontrol.CommitUnknown {
			result.Code = TransactionUnknown
			f.uncertain = true
		}
		if result.Commit == statecontrol.Committed {
			result.Code = TransactionUnusable
			f.uncertain = true
		}
	}
	if p.failed || !liveTransactionOriginal(ctx, f.guard.currentCeiling()) || !f.guard.credentials() {
		f.failed, f.uncertain = true, true
		if result.Commit == statecontrol.Committed {
			result.Code = TransactionUnusable
		} else if result.Commit == statecontrol.CommitUnknown {
			result.Code = TransactionUnknown
		} else {
			result.Code = TransactionCleanup
		}
		result.Time = statecontrol.UTC{}
		result.Ordinal = 0
		result.Binding = statecontrol.Binding{}
	}
	if WriteTransactionResult(out, result) != nil {
		f.failed, f.uncertain = true, true
		return ErrAdmission
	}
	if result.Code == TransactionOK && v.Action == ReserveAttempt && f.readPhase == ProposeMutation {
		f.readReserved = true
	}
	if result.Code == TransactionOK && v.Action == RegisterFresh {
		// Original successful operation only: a later read of registered rows or
		// caller-supplied acknowledgement cannot revive an orphan bootstrap.
		f.registration, f.registered = v.Key, true
		f.inspected = false
	}
	if result.Code == TransactionOK && v.Action == InspectFresh {
		f.inspected = true
	}
	if result.Code == TransactionOK && v.Action == LoadState {
		return writeHydratedState(out, &state)
	}
	return nil
}
func liveTransactionOriginal(ctx context.Context, ceiling time.Time) bool {
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(ceiling) {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && !d.After(ceiling) && time.Now().Before(d)
}
func (f *databaseTransactions) close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if f.readPhase != 0 {
		if f.outer == nil || f.outer.control == nil {
			f.uncertain = true
		} else {
			o, e := f.outer.control.AbortRead()
			if e != nil || o.Commit != statecontrol.RolledBack {
				f.uncertain = true
			} else {
				f.readPhase = 0
			}
		}
	}
	if f.freshPhase != 0 {
		if f.outer == nil || f.outer.control == nil {
			f.uncertain = true
		} else {
			out, e := f.outer.control.AbortFresh()
			if e != nil || out.Commit != statecontrol.RolledBack {
				f.uncertain = true
			} else {
				f.freshPhase = 0
			}
		}
	}
	if f.outer != nil && f.outer.close(ctx) != nil {
		f.uncertain = true
	}
	if f.bookkeeping != nil && f.bookkeeping.close(ctx) != nil {
		f.uncertain = true
	}
	if f.uncertain {
		return ErrCleanup
	}
	return nil
}
