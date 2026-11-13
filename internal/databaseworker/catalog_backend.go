// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// No observed descriptor, IPC field or mutable file can provide expectations.
// A separately reviewed signed native profile must eventually replace this nil.
// This continuation leaves databaseStateCatalogAdmitted literally false.
func compiledCatalogExpected() []byte { return nil }

const catalogBeginSQL = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"
const catalogRollbackSQL = "ROLLBACK;"

// ONLY excludes inheritance expansion; all expected names occur in fixed order.
// ACCESS SHARE is available under the admitted SELECT grants and fences table
// replacement/ACCESS EXCLUSIVE DDL, not every privileged catalog/role mutation.
// Fresh full observations below remain required; the trusted DBA boundary stays.
const catalogLockSQL = `LOCK TABLE
 ONLY aervium_audit.audit_event, ONLY aervium_audit.export_state,
 ONLY aervium_bookkeeping.account_anchor, ONLY aervium_bookkeeping.decision_watermark,
 ONLY aervium_bookkeeping.encryption_attempt, ONLY aervium_bookkeeping.wrapping_key_lifetime,
 ONLY aervium_endpoint.active_state, ONLY aervium_endpoint.certificate,
 ONLY aervium_endpoint.live_secret, ONLY aervium_endpoint.record_lifetime,
 ONLY aervium_identity.account_state, ONLY aervium_identity.credential_secret,
 ONLY aervium_identity.inline_policy, ONLY aervium_identity.live_credential,
 ONLY aervium_identity.live_principal, ONLY aervium_identity.object_lifetime,
 ONLY aervium_identity.trust_binding, ONLY aervium_manifest.installation
 IN ACCESS SHARE MODE;`

// Private linkage provenance only: these numeric identities never enter the
// symbolic artifact, IPC, public errors or native expectation descriptor.
const catalogDiscoverySQL = `SELECT n.nspname::text AS schema, c.relname::text AS name,
 c.oid::bigint AS relation_oid, c.reltype::bigint AS row_oid,
 t.typarray::bigint AS array_oid, c.reltoastrelid::bigint AS toast_oid
 FROM pg_catalog.pg_class AS c
 LEFT JOIN pg_catalog.pg_namespace AS n ON n.oid=c.relnamespace
 LEFT JOIN pg_catalog.pg_type AS t ON t.oid=c.reltype
 WHERE n.nspname IN ('aervium_audit','aervium_bookkeeping','aervium_endpoint',
 'aervium_identity','aervium_manifest') AND c.relkind <> 'i' LIMIT 19;`

type catalogObject struct {
	schema, name                string
	relation, row, array, toast int64
}

// The original advisory guard connection owns the C13 transaction and locks.
// The existing sequential bookkeeping connection supplies fresh snapshots;
// no fifth connection, new child, administrator override or exporter borrowing.
type databaseCatalog struct {
	guard                     *pgxDatabase
	connection                catalogConnection
	session                   *catalogSession
	objects                   map[string]catalogObject
	expected                  []byte
	active, failed, uncertain bool
	deadline                  time.Time
	span                      context.Context
	stopSpan                  context.CancelFunc
}

func (c *databaseCatalog) live(ctx context.Context) bool {
	return c != nil && c.guard != nil && !c.failed && !c.uncertain && c.connection != nil && c.connection.catalogLive(ctx) && liveTransactionContext(ctx, c.guard.currentCeiling()) && (!c.active || c.span != nil && c.span.Err() == nil && !c.deadline.IsZero() && time.Now().Before(c.deadline))
}
func (c *databaseCatalog) reject() error {
	c.failed = true
	c.uncertain = true
	if c.guard != nil {
		c.guard.failed = true
	}
	return ErrAdmission
}

func catalogStatement(sql string, status byte) (transactionProjection, bool) {
	if status != 'I' && status != 'T' {
		return transactionProjection{}, false
	}
	if catalogTimeoutUtility(sql) {
		return transactionProjection{tag: "SET", status: 'T'}, status == 'T'
	}
	switch sql {
	case catalogBeginSQL:
		return transactionProjection{tag: "BEGIN", status: 'T'}, true
	case catalogRollbackSQL:
		return transactionProjection{tag: "ROLLBACK", status: 'I'}, true
	case catalogLockSQL:
		return transactionProjection{tag: "LOCK TABLE", status: 'T'}, true
	case catalogDiscoverySQL:
		return transactionProjection{columns: []transactionColumn{{"schema", 25, 63, false}, {"name", 25, 63, false}, {"relation_oid", 20, 20, false}, {"row_oid", 20, 20, false}, {"array_oid", 20, 20, false}, {"toast_oid", 20, 20, false}}, rows: 19, tag: "SELECT", status: status}, true
	case catalogTimeoutSQL, databaseLockSQL, databaseUnlockSQL, databaseHeldSQL, databaseIdentitySQL, databaseInstallerIdentitySQL:
		return transactionProjection{columns: []transactionColumn{{"ok", 16, 1, false}}, rows: 1, tag: "SELECT", status: status}, true
	}
	q, ok := catalogscope.SpecForStatement(sql)
	if !ok {
		return transactionProjection{}, false
	}
	p := transactionProjection{rows: q.MaxRows, tag: "SELECT", status: 'T'}
	for _, col := range q.Columns {
		p.columns = append(p.columns, transactionColumn{col.Name, col.OID, col.MaxBytes, col.Nullable})
	}
	return p, p.valid()
}

func (c *databaseCatalog) begin(ctx context.Context) error {
	if !c.live(ctx) || c.active || catalogscope.ValidateFull(c.expected) != nil || c.connection.catalogStatus() != 'I' {
		return c.reject()
	}
	c.deadline, _ = ctx.Deadline() // This original RR span, including protected use/finish, stays <=5s.
	c.span, c.stopSpan = context.WithDeadline(c.guard.lifetime, c.deadline)
	objects, e := catalogDiscover(ctx, c.connection)
	if e != nil {
		return c.reject()
	}
	// Lock before the first SELECT in the repeatable-read transaction, then
	// rediscover against private original identities to catch replacement races.
	if catalogExec(ctx, c.connection, catalogBeginSQL, "BEGIN", 'T') != nil {
		return c.reject()
	}
	c.active = true
	if catalogExec(ctx, c.connection, catalogLockSQL, "LOCK TABLE", 'T') != nil {
		return c.reject()
	}
	locked, e := catalogDiscover(ctx, c.connection)
	if e != nil || !catalogSameObjects(objects, locked) {
		return c.reject()
	}
	c.objects = locked
	c.session = &catalogSession{connection: c.connection, ctx: ctx, peer: c.guard.role(), target: c.guard.plan.values.Database.Name}
	observed, e := catalogscope.ObserveInstalled(ctx, c.guard.role(), c.session)
	if e != nil || catalogscope.CompareFull(c.expected, observed.Bytes) != nil || !c.live(ctx) {
		return c.reject()
	}
	return nil
}

func catalogSameObjects(a, b map[string]catalogObject) bool {
	if len(a) != 18 || len(b) != 18 {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
func catalogDiscover(ctx context.Context, p catalogConnection) (map[string]catalogObject, error) {
	if p == nil || !p.catalogLive(ctx) {
		return nil, ErrAdmission
	}
	rows, e := p.catalogQuery(ctx, catalogDiscoverySQL, pgx.QueryExecModeSimpleProtocol)
	if rows == nil {
		return nil, ErrAdmission
	}
	defer rows.Close()
	if e != nil {
		return nil, ErrAdmission
	}
	fields := rows.FieldDescriptions()
	want := []string{"schema", "name", "relation_oid", "row_oid", "array_oid", "toast_oid"}
	if len(fields) != len(want) {
		return nil, ErrAdmission
	}
	for i, f := range fields {
		oid := uint32(20)
		if i < 2 {
			oid = 25
		}
		if f.Name != want[i] || f.DataTypeOID != oid || f.Format != 0 {
			return nil, ErrAdmission
		}
	}
	out := map[string]catalogObject{}
	seen := map[int64]bool{}
	for rows.Next() {
		if len(out) >= 18 || !p.catalogLive(ctx) {
			return nil, ErrAdmission
		}
		v := rows.RawValues()
		if len(v) != 6 {
			return nil, ErrAdmission
		}
		o := catalogObject{schema: string(v[0]), name: string(v[1])}
		refs := []*int64{&o.relation, &o.row, &o.array, &o.toast}
		for i, dst := range refs {
			n, e := strconv.ParseInt(string(v[i+2]), 10, 64)
			if e != nil || n < 0 || n > 4294967295 || strconv.FormatInt(n, 10) != string(v[i+2]) || i < 3 && n == 0 {
				return nil, ErrAdmission
			}
			*dst = n
		}
		if !catalogKnownTable(o.schema, o.name) || out[o.name].name != "" || seen[o.relation] {
			return nil, ErrAdmission
		}
		seen[o.relation] = true
		out[o.name] = o
	}
	if rows.Err() != nil || len(out) != 18 || rows.CommandTag().String() != "SELECT 18" || !p.catalogComplete() || !p.catalogLive(ctx) {
		return nil, ErrAdmission
	}
	return out, nil
}

func catalogKnownTable(schema, name string) bool {
	// The same source identities are exposed by the immutable fixed lock list;
	// compare whole tokens, never substring/name-prefix equivalence.
	for _, v := range []catalogObject{
		{schema: "aervium_audit", name: "audit_event"}, {schema: "aervium_audit", name: "export_state"},
		{schema: "aervium_bookkeeping", name: "account_anchor"}, {schema: "aervium_bookkeeping", name: "decision_watermark"}, {schema: "aervium_bookkeeping", name: "encryption_attempt"}, {schema: "aervium_bookkeeping", name: "wrapping_key_lifetime"},
		{schema: "aervium_endpoint", name: "active_state"}, {schema: "aervium_endpoint", name: "certificate"}, {schema: "aervium_endpoint", name: "live_secret"}, {schema: "aervium_endpoint", name: "record_lifetime"},
		{schema: "aervium_identity", name: "account_state"}, {schema: "aervium_identity", name: "credential_secret"}, {schema: "aervium_identity", name: "inline_policy"}, {schema: "aervium_identity", name: "live_credential"}, {schema: "aervium_identity", name: "live_principal"}, {schema: "aervium_identity", name: "object_lifetime"}, {schema: "aervium_identity", name: "trust_binding"}, {schema: "aervium_manifest", name: "installation"},
	} {
		if v.schema == schema && v.name == name {
			return true
		}
	}
	return false
}

func catalogExec(ctx context.Context, p catalogConnection, sql, tag string, status byte) error {
	if p == nil || !p.catalogLive(ctx) {
		return ErrAdmission
	}
	result, e := p.catalogExec(ctx, sql, pgx.QueryExecModeSimpleProtocol)
	if e != nil || result.String() != tag || p.catalogStatus() != status || !p.catalogComplete() || !p.catalogLive(ctx) {
		return ErrAdmission
	}
	return nil
}

// A new complete snapshot outside the retained RR view detects shared-role,
// ACL/function and other drift not excluded by table ACCESS SHARE. It is closed
// positively BEFORE returning to the original protected operation. This does not
// claim atomic exclusion of a malicious trusted DBA between check and use.
func (c *databaseCatalog) preuse(ctx context.Context) error {
	if !c.live(ctx) || !c.active || c.session == nil || c.connection.catalogStatus() != 'T' {
		return c.reject()
	}
	p, e := c.guard.catalogFreshConnection(ctx)
	if e != nil {
		return c.reject()
	}
	return c.preuseOn(ctx, p)
}

// This same private path is exercised with intercepted links in pure tests;
// installed callers supply only the original accounted bookkeeping connection.
func (c *databaseCatalog) preuseOn(ctx context.Context, p catalogConnection) error {
	if !c.live(ctx) || !c.active || c.session == nil || c.connection.catalogStatus() != 'T' || p == nil {
		return c.reject()
	}
	work, cancel := context.WithDeadline(ctx, c.deadline)
	defer cancel()
	ctx = work // Never renew the original snapshot/dependency attempt.
	if p.catalogStatus() != 'I' || catalogExec(ctx, p, catalogBeginSQL, "BEGIN", 'T') != nil {
		return c.reject()
	}
	s := &catalogSession{connection: p, ctx: ctx, peer: c.guard.role(), target: c.guard.plan.values.Database.Name}
	objects, e := catalogDiscover(ctx, p)
	if e == nil && !catalogSameObjects(c.objects, objects) {
		e = ErrAdmission
	}
	var observed catalogscope.Result
	if e == nil {
		observed, e = catalogscope.ObserveInstalled(ctx, c.guard.role(), s)
	}
	if s.Close() != nil {
		return c.reject()
	}
	if e != nil || catalogscope.CompareFull(c.expected, observed.Bytes) != nil || !c.live(ctx) {
		return c.reject()
	}
	return nil
}

func (p *pgxDatabase) catalogFreshConnection(ctx context.Context) (*transactionDatabase, error) {
	if p.transactions == nil {
		p.transactions = &databaseTransactions{guard: p}
	}
	f := p.transactions
	if f.failed || f.uncertain {
		return nil, ErrAdmission
	}
	if f.bookkeeping == nil {
		f.bookkeeping = &transactionDatabase{}
		if f.bookkeeping.openWithin(ctx, p.lifetime, p.plan, statecontrol.Binding{}) != nil {
			f.failed, f.uncertain = true, true
			return nil, ErrAdmission
		}
	}
	if f.bookkeeping.base == nil || f.bookkeeping.failed || f.bookkeeping.base.conn == nil || f.bookkeeping.base.conn.IsClosed() {
		return nil, ErrAdmission
	}
	return f.bookkeeping, nil
}

func (c *databaseCatalog) finish(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if !c.active {
		if c.failed || c.uncertain {
			return ErrCleanup
		}
		return nil
	}
	if ctx == nil || c.deadline.IsZero() || !time.Now().Before(c.deadline) {
		return c.reject()
	}
	work, cancel, boundErr := c.guard.cleanupContext(ctx)
	if boundErr != nil {
		return c.reject()
	}
	defer cancel()
	work, stopAtSpan := context.WithDeadline(work, c.deadline)
	defer stopAtSpan()
	var e error
	if c.session != nil {
		e = c.session.closeWithContext(work)
	} else {
		e = catalogExec(work, c.connection, catalogRollbackSQL, "ROLLBACK", 'I')
	}
	if e != nil {
		return c.reject()
	}
	c.active = false
	if c.stopSpan != nil {
		c.stopSpan()
	}
	c.session = nil
	c.objects = nil
	if c.failed || c.uncertain {
		return ErrCleanup
	}
	return nil
}

// Rows enforce fixed field OIDs/formats and lossless scalar decoding after the
// original transactionFrames has bounded the complete PG frame before prefetch.
type catalogSession struct {
	connection     catalogConnection
	ctx            context.Context
	peer, target   string
	index          int
	current        *catalogRows
	closed, failed bool
}

func (s *catalogSession) Query(ctx context.Context, sql string) (catalogroles.Rows, error) {
	if s == nil || s.closed || s.failed || s.current != nil || ctx != s.ctx || !s.connection.catalogLive(ctx) {
		return nil, ErrAdmission
	}
	spec, ok := catalogscope.FullQuerySpec(s.index, true)
	if !ok || spec.SQL != sql {
		s.failed = true
		return nil, ErrAdmission
	}
	args := []any{pgx.QueryExecModeSimpleProtocol}
	if s.index == 0 {
		args = append(args, s.target)
	}
	rows, e := s.connection.catalogQuery(ctx, sql, args...)
	if rows == nil {
		s.failed = true
		return nil, ErrAdmission
	}
	r := &catalogRows{session: s, rows: rows, spec: spec}
	s.current = r
	if e != nil {
		r.err = ErrAdmission
		return r, r.err
	}
	fields := rows.FieldDescriptions()
	if len(fields) != len(spec.Columns) {
		r.err = ErrAdmission
		return r, r.err
	}
	for i, f := range fields {
		c := spec.Columns[i]
		if f.Name != c.Name || f.DataTypeOID != c.OID || f.Format != 0 {
			r.err = ErrAdmission
			return r, r.err
		}
	}
	return r, nil
}
func (s *catalogSession) Close() error {
	if s == nil {
		return ErrCleanup
	}
	return s.closeWithContext(s.ctx)
}
func (s *catalogSession) closeWithContext(ctx context.Context) error {
	if s == nil {
		return ErrCleanup
	}
	if s.closed {
		if s.failed {
			return ErrCleanup
		}
		return nil
	}
	s.closed = true
	if s.current != nil && s.current.Close() != nil {
		s.failed = true
	}
	if catalogExec(ctx, s.connection, catalogRollbackSQL, "ROLLBACK", 'I') != nil {
		s.failed = true
	}
	if s.failed {
		return ErrCleanup
	}
	return nil
}

type catalogRows struct {
	session *catalogSession
	rows    pgx.Rows
	spec    catalogscope.QuerySpec
	count   int
	closed  bool
	err     error
}

func (r *catalogRows) Columns() ([]string, error) {
	if r.closed || r.err != nil {
		return nil, ErrAdmission
	}
	out := []string{}
	for _, c := range r.spec.Columns {
		out = append(out, c.Name)
	}
	return out, nil
}
func (r *catalogRows) Next() bool {
	if r.closed || r.err != nil {
		return false
	}
	if !r.session.connection.catalogLive(r.session.ctx) {
		r.err = ErrAdmission
		return false
	}
	if !r.rows.Next() {
		return false
	}
	if r.count >= r.spec.MaxRows {
		r.err = ErrAdmission
		return false
	}
	r.count++
	return true
}
func (r *catalogRows) Scan(destinations ...any) error {
	if r.closed || r.err != nil || len(destinations) != len(r.spec.Columns) {
		return ErrAdmission
	}
	v := r.rows.RawValues()
	if len(v) != len(destinations) {
		return ErrAdmission
	}
	out := make([]any, len(v))
	for i, raw := range v {
		if p, ok := destinations[i].(*any); !ok || p == nil {
			return ErrAdmission
		}
		c := r.spec.Columns[i]
		if raw == nil {
			if !c.Nullable {
				return ErrAdmission
			}
			continue
		}
		if len(raw) > c.MaxBytes {
			return ErrAdmission
		}
		switch c.OID {
		case 25:
			out[i] = string(raw)
		case 16:
			if len(raw) != 1 || (raw[0] != 't' && raw[0] != 'f') {
				return ErrAdmission
			}
			out[i] = raw[0] == 't'
		case 20:
			n, e := strconv.ParseInt(string(raw), 10, 64)
			if e != nil || strconv.FormatInt(n, 10) != string(raw) {
				return ErrAdmission
			}
			out[i] = n
		default:
			return ErrAdmission
		}
	}
	for i, value := range out {
		*destinations[i].(*any) = value
	}
	return nil
}
func (r *catalogRows) Err() error {
	if r.err != nil {
		return r.err
	}
	if r.rows.Err() != nil {
		return ErrAdmission
	}
	return nil
}
func (r *catalogRows) Close() error {
	if r.closed {
		return r.err
	}
	r.closed = true
	r.rows.Close()
	if r.Err() != nil || r.rows.CommandTag().String() != "SELECT "+strconv.Itoa(r.count) || !r.session.connection.catalogComplete() || !r.session.connection.catalogLive(r.session.ctx) {
		r.err = ErrCleanup
		r.session.failed = true
	}
	if r.err == nil {
		r.session.index++
	}
	r.session.current = nil
	return r.err
}

// Session-local timeout updates retain the original finite budget. This fixed
// SELECT has one bounded boolean result in either I or T, not an unbounded SET
// sequence or persistent configuration change.
const catalogTimeoutSQL = `SELECT
 pg_catalog.set_config('statement_timeout',$1::bigint::text || 'ms',false)::pg_catalog.interval
   = $1::bigint * INTERVAL '1 millisecond'
 AND pg_catalog.set_config('lock_timeout',$1::bigint::text || 'ms',false)::pg_catalog.interval
   = $1::bigint * INTERVAL '1 millisecond' AS ok;`

func (c *databaseCatalog) boolean(ctx context.Context, sql string, args ...any) (bool, error) {
	if !c.live(ctx) {
		return false, ErrAdmission
	}
	if c.active {
		work, cancel := context.WithDeadline(ctx, c.deadline)
		defer cancel()
		ctx = work
	}
	return c.booleanRaw(ctx, sql, args...)
}

func (c *databaseCatalog) booleanRaw(ctx context.Context, sql string, args ...any) (bool, error) {
	p := c.connection
	rows, e := p.catalogQuery(ctx, sql, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...)
	if rows == nil {
		return false, ErrAdmission
	}
	defer rows.Close()
	if e != nil {
		return false, ErrAdmission
	}
	fields := rows.FieldDescriptions()
	if len(fields) != 1 || fields[0].Name != "ok" || fields[0].DataTypeOID != 16 || fields[0].Format != 0 || !rows.Next() {
		return false, ErrAdmission
	}
	v := rows.RawValues()
	if len(v) != 1 || len(v[0]) != 1 || (v[0][0] != 't' && v[0][0] != 'f') {
		return false, ErrAdmission
	}
	value := v[0][0] == 't'
	if rows.Next() || rows.Err() != nil || rows.CommandTag().String() != "SELECT 1" || !p.catalogComplete() || !p.catalogLive(ctx) {
		return false, ErrAdmission
	}
	return value, nil
}

// Existing transactionDatabase is the concrete link; no new connection owner,
// background worker, supervisor or dynamic query endpoint is introduced.
type catalogConnection interface {
	catalogQuery(context.Context, string, ...any) (pgx.Rows, error)
	catalogExec(context.Context, string, ...any) (pgconn.CommandTag, error)
	catalogStatus() byte
	catalogComplete() bool
	catalogLive(context.Context) bool
}

func (p *transactionDatabase) catalogQuery(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if !p.catalogLive(ctx) {
		return nil, ErrAdmission
	}
	if sql != catalogTimeoutSQL && p.catalogRefresh(ctx) != nil {
		return nil, ErrAdmission
	}
	return p.base.conn.Query(ctx, sql, args...)
}
func (p *transactionDatabase) catalogExec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if !p.catalogLive(ctx) {
		return pgconn.CommandTag{}, ErrAdmission
	}
	if p.catalogRefreshFor(ctx, sql == catalogLockSQL) != nil {
		return pgconn.CommandTag{}, ErrAdmission
	}
	return p.base.conn.Exec(ctx, sql, args...)
}
func (p *transactionDatabase) catalogStatus() byte {
	if p == nil || p.base == nil || p.base.conn == nil {
		return 0
	}
	return p.base.conn.PgConn().TxStatus()
}
func (p *transactionDatabase) catalogComplete() bool {
	return p != nil && !p.failed && p.wire != nil && p.wire.complete()
}
func (p *transactionDatabase) catalogLive(ctx context.Context) bool {
	return p != nil && p.base != nil && p.base.conn != nil && !p.base.conn.IsClosed() && !p.failed && liveTransactionContext(ctx, p.base.currentCeiling()) && p.base.credentials()
}

// Install each server-side timeout from the SAME current attempt's remaining
// milliseconds before issuing its next statement. No tracer recursion, new
// deadline or asynchronous SET runs behind the caller's owned operation.
func (p *transactionDatabase) catalogRefresh(ctx context.Context) error {
	return p.catalogRefreshFor(ctx, false)
}
func (p *transactionDatabase) catalogRefreshFor(ctx context.Context, beforeLocks bool) error {
	ms, e := backendRemainingMilliseconds(ctx)
	if e != nil {
		return ErrAdmission
	}
	statements, ok := catalogTimeoutRefreshStatements(beforeLocks, ms)
	if !ok {
		return ErrAdmission
	}
	if beforeLocks {
		for _, sql := range statements {
			tag, e := p.base.conn.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol)
			if e != nil || tag.String() != "SET" || p.catalogStatus() != 'T' || !p.catalogComplete() || !p.catalogLive(ctx) {
				return ErrAdmission
			}
		}
		return nil
	}
	rows, e := p.base.conn.Query(ctx, statements[0], pgx.QueryExecModeSimpleProtocol, strconv.FormatInt(ms, 10))
	if rows == nil {
		return ErrAdmission
	}
	defer rows.Close()
	if e != nil {
		return ErrAdmission
	}
	fields := rows.FieldDescriptions()
	if len(fields) != 1 || fields[0].Name != "ok" || fields[0].DataTypeOID != 16 || fields[0].Format != 0 || !rows.Next() {
		return ErrAdmission
	}
	values := rows.RawValues()
	if len(values) != 1 || string(values[0]) != "t" || rows.Next() || rows.Err() != nil || rows.CommandTag().String() != "SELECT 1" || !p.catalogComplete() || !p.catalogLive(ctx) {
		return ErrAdmission
	}
	return nil
}

// LOCK must precede the first SELECT in RR. These utility SET LOCAL statements
// refresh the same finite budget without SELECT/set_config freezing a snapshot.
func catalogTimeoutRefreshStatements(beforeLocks bool, ms int64) ([]string, bool) {
	if ms < 1 || ms > 5000 {
		return nil, false
	}
	if !beforeLocks {
		return []string{catalogTimeoutSQL}, true
	}
	value := strconv.FormatInt(ms, 10)
	return []string{"SET LOCAL statement_timeout = '" + value + "ms';", "SET LOCAL lock_timeout = '" + value + "ms';"}, true
}
func catalogTimeoutUtility(sql string) bool {
	for _, prefix := range []string{"SET LOCAL statement_timeout = '", "SET LOCAL lock_timeout = '"} {
		body, ok := strings.CutPrefix(sql, prefix)
		if !ok {
			continue
		}
		number, ok := strings.CutSuffix(body, "ms';")
		if !ok {
			return false
		}
		ms, e := strconv.ParseInt(number, 10, 64)
		if e != nil || strconv.FormatInt(ms, 10) != number {
			return false
		}
		statements, ok := catalogTimeoutRefreshStatements(true, ms)
		return ok && (sql == statements[0] || sql == statements[1])
	}
	return false
}
