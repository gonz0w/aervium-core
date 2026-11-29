// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/aervium-core/internal/catalogwire"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/servicephase"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/jackc/pgx/v5/pgproto3"
)

// The engine belongs only inside the fixed child. Local cleanup is not a
// parent ownership release: original child Wait/pipe and server proofs remain
// separate. No connection, key, SQL text or caller-selected role is exposed.
// A fixed startup reserve and one envelope per possible boolean query cover
// open, try-lock, two queries per Check, and the single unlock. This private
// finite product profile does not change the disposable catalogwire fixture.
const databaseSendBytes = 4096 + (2*MaxChecks+3)*4096

type pgxDatabase struct {
	operation       sync.Mutex
	closing         atomic.Bool
	closeOnce       sync.Once
	closeErr        error
	plan            databasePlan
	lifetime        context.Context
	deadline        time.Time
	attempted       bool
	failed          bool
	lockTried       bool
	lockUncertain   bool
	locked          bool
	conn            *pgx.Conn
	wire            *databaseFrames
	dialMu          sync.Mutex
	dialUsed        bool
	transport       *databaseTransport
	transaction     bool // Fixed child-owned auxiliary connection, never the guard.
	transactionWire *transactionFrames
	transactions    *databaseTransactions
	installation    *databaseInstallation
	exports         *databaseExports
	catalog         *databaseCatalog
}

func newDatabaseConnection(plan databasePlan) databaseConnection {
	plan.initial.Groups = slices.Clone(plan.initial.Groups)
	return &pgxDatabase{plan: plan}
}

func (p *pgxDatabase) role() string {
	if p.plan.administrator {
		return "postgres"
	}
	return "aervium_runtime"
}

func backendPlanValid(p databasePlan) bool {
	if p.install && (!p.administrator || p.service) {
		return false
	}
	if (p.service && p.administrator) || (p.administrator && !p.installer.valid()) || (!p.administrator && p.installer != (InstallerBinding{})) || !credentialShape(p.initial) || !peerName(p.peer) || p.administrator != (p.initial.RealUID == 0) || p.administrator && (p.peer != "root" || p.initial.RealGID != 0) || !p.administrator && p.initial.RealUID != p.values.Owners.WriterUID {
		return false
	}
	_, err := encodeConfig(p.values)
	return err == nil
}

func backendEnvironment(env []string, deadline time.Time) bool {
	d, err := entryDeadline(env)
	return err == nil && d.Equal(deadline)
}

func (p *pgxDatabase) address() string {
	return p.plan.values.Database.SocketDir + "/.s.PGSQL." + strconv.FormatUint(uint64(p.plan.values.Database.Port), 10)
}

// Parser construction runs only after exact child-environment and plan checks.
// The accepted parser still stats its three built-in socket defaults. No HOME,
// PG*, service/TLS discovery or default OS-user lookup can select this route.
func (p *pgxDatabase) driverConfig(ctx context.Context) (*pgx.ConnConfig, error) {
	if !backendPlanValid(p.plan) || !backendEnvironment(os.Environ(), p.deadline) {
		return nil, errDatabaseAdmission
	}
	dsn := "host=" + p.plan.values.Database.SocketDir + " port=" + strconv.FormatUint(uint64(p.plan.values.Database.Port), 10) + " database=" + p.plan.values.Database.Name + " user=" + p.role() + " sslmode=disable passfile=/dev/null target_session_attrs=any require_auth=none min_protocol_version=3.0 max_protocol_version=3.0 statement_cache_capacity=0 description_cache_capacity=0 default_query_exec_mode=simple_protocol"
	keys := []string{"host", "port", "database", "user", "sslmode", "passfile", "target_session_attrs", "require_auth", "min_protocol_version", "max_protocol_version", "statement_cache_capacity", "description_cache_capacity", "default_query_exec_mode"}
	cfg, err := pgx.ParseConfigWithOptions(dsn, pgx.ParseConfigOptions{ParseConfigOptions: pgconn.ParseConfigOptions{ConnStringAllowedKeys: keys}})
	if err != nil || cfg.Host != p.plan.values.Database.SocketDir || cfg.Port != p.plan.values.Database.Port || cfg.Database != p.plan.values.Database.Name || cfg.User != p.role() || cfg.Password != "" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || len(cfg.RuntimeParams) != 0 || cfg.RequireAuth != "none" || cfg.MinProtocolVersion != "3.0" || cfg.MaxProtocolVersion != "3.0" || cfg.StatementCacheCapacity != 0 || cfg.DescriptionCacheCapacity != 0 || cfg.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		return nil, errDatabaseAdmission
	}
	ms, err := backendRemainingMilliseconds(ctx)
	if err != nil {
		return nil, errDatabaseAdmission
	}
	timeout := strconv.FormatInt(ms, 10) + "ms"
	cfg.RuntimeParams = map[string]string{"client_encoding": "UTF8", "standard_conforming_strings": "on", "search_path": "pg_catalog", "TimeZone": "UTC", "DateStyle": "ISO, YMD", "application_name": "aervium-database-worker-v1", "default_transaction_read_only": "on", "statement_timeout": timeout, "lock_timeout": timeout}
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	cfg.Tracer, cfg.AfterConnect, cfg.AfterNetConnect, cfg.ValidateConnect = nil, nil, nil, nil
	cfg.OnNotice, cfg.OnNotification, cfg.OnPgError, cfg.OAuthTokenProvider = nil, nil, nil, nil
	cfg.LookupFunc = func(context.Context, string) ([]string, error) { return nil, errDatabaseAdmission }
	cfg.DialFunc = func(_ context.Context, network, address string) (net.Conn, error) {
		return p.dial(ctx, network, address)
	}
	cfg.MaxProtocolMessageBodyLen = catalogwire.BodyBytes
	cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		// Exactly one frontend is constructed by the single admitted connection.
		if p.plan.service {
			if p.wire == nil || p.transport == nil || p.transport.guard != p.wire {
				r = bytes.NewReader(nil)
			}
		} else if p.wire != nil {
			r = bytes.NewReader(nil)
		} else {
			p.wire = &databaseFrames{source: r}
			r = p.wire
		}
		f := pgproto3.NewFrontend(r, w)
		f.SetMaxBodyLen(catalogwire.BodyBytes)
		return f
	}
	cfg.BuildContextWatcherHandler = func(c *pgconn.PgConn) ctxwatch.Handler {
		return &pgconn.DeadlineContextWatcherHandler{Conn: c.Conn(), DeadlineDelay: 0}
	}
	return cfg, nil
}

func (p *pgxDatabase) credentials() bool {
	c, err := localidentity.CaptureCredentials()
	return err == nil && sameCredentials(p.plan.initial, c)
}

func (p *pgxDatabase) dial(ctx context.Context, network, address string) (net.Conn, error) {
	p.dialMu.Lock()
	defer p.dialMu.Unlock()
	if p.dialUsed {
		return nil, errDatabaseAdmission // Includes driver cancel/async-close/fallback dials.
	}
	p.dialUsed = true
	if p.closing.Load() || network != "unix" || address != p.address() || ctx == nil || ctx.Err() != nil || !p.credentials() {
		return nil, errDatabaseAdmission
	}
	d, ok := ctx.Deadline()
	if !ok || !d.After(time.Now()) || d.After(p.deadline) || d.After(time.Now().Add(5*time.Second)) {
		return nil, errDatabaseAdmission
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", p.address())
	if raw == nil {
		return nil, errDatabaseAdmission
	}
	t := &databaseTransport{raw: raw, ceiling: p.deadline, limit: d, transaction: p.transaction, phase: servicephase.From(p.lifetime)}
	if p.transaction {
		if p.transactionWire == nil || p.transactionWire.source != nil {
			p.transport = t
			return nil, errDatabaseAdmission
		}
		t.frames = p.transactionWire
		t.frames.source = transactionRawReader{transport: t}
	}
	if p.plan.service && !p.transaction {
		t.guard = &databaseFrames{}
		t.guard.source = transactionRawReader{transport: t}
		p.wire = t.guard
	}
	p.transport = t // Retained even if dial/inspection/deadline setup fails.
	if err != nil || raw.SetDeadline(d) != nil || inspectDatabasePeer(raw, address, p.plan.values.Owners.PostgresUID, p.plan.installer.ListenerPID) != nil || !p.credentials() || ctx.Err() != nil || p.closing.Load() {
		return nil, errDatabaseAdmission
	}
	return t, nil
}

func (p *pgxDatabase) attempt(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if !serviceSQLAllowed(ctx) || ctx == nil || ctx.Err() != nil || p.lifetime == nil || p.lifetime.Err() != nil || p.closing.Load() || p.failed {
		return nil, nil, errDatabaseAdmission
	}
	work, cancel, err := p.cleanupContext(ctx)
	if err != nil {
		return nil, nil, errDatabaseAdmission
	}
	if !p.credentials() {
		cancel()
		return nil, nil, errDatabaseAdmission
	}
	if p.transport != nil && !p.transport.begin(work) {
		cancel()
		return nil, nil, errDatabaseAdmission
	}
	return work, cancel, nil
}

// A successful finite operation leaves no per-attempt deadline running during
// the protocol's bounded idle hold. Any private reader still unwinding sees the
// ORIGINAL action ceiling; the next operation installs its own <=5s cap.
func (p *pgxDatabase) finishAttempt(ctx context.Context) bool {
	return ctx.Err() == nil && p.lifetime.Err() == nil && !p.closing.Load() && p.transport != nil && p.transport.idle()
}

func (p *pgxDatabase) open(ctx context.Context) (result error) {
	p.operation.Lock()
	defer p.operation.Unlock()
	defer func() { p.failed = p.failed || result != nil }()
	if (p.plan.install && !databaseStateCatalogAdmitted()) || p.attempted || p.closing.Load() || ctx == nil || ctx.Err() != nil || !backendPlanValid(p.plan) || !databasePlatform() {
		return errDatabaseAdmission
	}
	p.attempted = true
	d, ok := ctx.Deadline()
	if !ok || !d.After(time.Now()) || d.After(time.Now().Add(60*time.Second)) {
		return errDatabaseAdmission
	}
	p.lifetime, p.deadline = ctx, d
	work, cancel, err := p.attempt(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if result == nil && !p.finishAttempt(work) {
			result = errDatabaseAdmission
		}
		cancel()
	}()
	if databaseStateCatalogAdmitted() && !p.plan.install {
		p.transaction, p.transactionWire = true, &transactionFrames{}
		connection := &transactionDatabase{base: p, wire: p.transactionWire}
		p.catalog = &databaseCatalog{guard: p, connection: connection, expected: compiledCatalogExpected()}
	}
	cfg, err := p.driverConfig(work)
	if err != nil {
		return errDatabaseAdmission
	}
	if p.catalog != nil {
		cfg.Tracer = transactionTracer{owner: p.catalog.connection.(*transactionDatabase)}
		cfg.MaxProtocolMessageBodyLen = transactionBodyBytes
		cfg.BuildFrontend = transactionFrontend(p.catalog.connection.(*transactionDatabase))
	}
	p.conn, err = pgx.ConnectConfig(work, cfg)
	if err != nil || p.conn == nil || (p.catalog == nil && (p.wire == nil || !p.wire.complete())) || (p.catalog != nil && !p.transactionWire.complete()) {
		return errDatabaseAdmission
	}
	ok, err = p.identity(work)
	if err != nil || !ok || ctx.Err() != nil || !p.credentials() || p.closing.Load() {
		return errDatabaseAdmission
	}
	return nil
}

// All predicates must positively return true; NULL and missing/extra data refuse.
// Full installation/catalog/cluster identity is an independent parent gate.
const databaseIdentityPredicate = `
 current_user::text = $1 AND session_user::text = $1
 AND system_user = $2 AND pg_catalog.current_database() = $3
 AND pg_catalog.current_setting('server_version_num') = '180006'
 AND pg_catalog.current_setting('fsync') = 'on'
 AND pg_catalog.current_setting('full_page_writes') = 'on'
 AND pg_catalog.current_setting('synchronous_commit') = 'on'
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user
   AND r.rolcanlogin AND r.rolsuper = $4
   AND ($4 OR (NOT r.rolinherit AND NOT r.rolcreaterole AND NOT r.rolcreatedb
     AND NOT r.rolreplication AND NOT r.rolbypassrls AND r.rolconnlimit = -1
     AND r.rolvaliduntil IS NULL AND r.rolconfig IS NULL)))
 AND (NOT $4 OR EXISTS (SELECT 1 FROM pg_catalog.pg_database AS d
   WHERE d.datname = pg_catalog.current_database() AND pg_catalog.pg_get_userbyid(d.datdba)::text = $1))`

const databaseIdentitySQL = "SELECT" + databaseIdentityPredicate + " AS ok;"

// A single fixed boolean query keeps the original envelope/count budget. Each
// native parameter occurs once; the derived auth paths use the admitted PGDATA.
// pg_control_system exposes bigint: reconstruct its unsigned system identifier
// without truncation so all nonzero uint64 native IDs compare losslessly.
const databaseInstallerIdentitySQL = `WITH native AS
 (SELECT $5::text AS data_dir, $6::text AS socket_dir, $7::numeric AS system_id)
 SELECT` + databaseIdentityPredicate + `
 AND pg_catalog.current_setting('data_directory') = native.data_dir
 AND pg_catalog.current_setting('unix_socket_directories') = native.socket_dir
 AND pg_catalog.current_setting('port') = $8
 AND pg_catalog.current_setting('hba_file') = native.data_dir || '/pg_hba.conf'
 AND pg_catalog.current_setting('ident_file') = native.data_dir || '/pg_ident.conf'
 AND system.system_identifier::numeric + CASE WHEN system.system_identifier < 0
   THEN 18446744073709551616::numeric ELSE 0::numeric END = native.system_id
 AS ok FROM native CROSS JOIN pg_catalog.pg_control_system() AS system;`

const databaseLockSQL = `SELECT pg_catalog.pg_try_advisory_lock(1095062102, 1) AS ok;`
const databaseUnlockSQL = `SELECT pg_catalog.pg_advisory_unlock(1095062102, 1) AS ok;`
const databaseHeldSQL = `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks AS l
 WHERE l.locktype = 'advisory' AND l.pid = pg_catalog.pg_backend_pid()
 AND l.database = (SELECT d.oid FROM pg_catalog.pg_database AS d WHERE d.datname = pg_catalog.current_database())
 AND l.classid = 1095062102::pg_catalog.oid AND l.objid = 1::pg_catalog.oid
 AND l.objsubid = 2 AND l.mode = 'ExclusiveLock' AND l.granted) AS ok;`

func (p *pgxDatabase) identity(ctx context.Context) (bool, error) {
	if p.plan.administrator {
		if !p.plan.installer.valid() {
			return false, errDatabaseAdmission
		}
		return p.boolean(ctx, databaseInstallerIdentitySQL, p.role(), "peer:"+p.plan.peer, p.plan.values.Database.Name, true,
			p.plan.values.Database.DataDir, p.plan.values.Database.SocketDir,
			strconv.FormatUint(p.plan.installer.SystemIdentifier, 10), strconv.FormatUint(uint64(p.plan.values.Database.Port), 10))
	}
	return p.boolean(ctx, databaseIdentitySQL, p.role(), "peer:"+p.plan.peer, p.plan.values.Database.Name, false)
}

func (p *pgxDatabase) boolean(ctx context.Context, sql string, args ...any) (bool, error) {
	if p.catalog != nil {
		return p.catalog.boolean(ctx, sql, args...)
	}
	if p.conn == nil || p.conn.IsClosed() || p.wire == nil || ctx.Err() != nil || p.refreshTimeouts(ctx) != nil || !p.wire.begin() {
		return false, errDatabaseAdmission
	}
	rows, err := p.conn.Query(ctx, sql, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...)
	if err != nil {
		return false, errDatabaseAdmission
	}
	defer rows.Close()
	fields := rows.FieldDescriptions()
	if len(fields) != 1 || fields[0].Name != "ok" || fields[0].DataTypeOID != 16 || fields[0].Format != 0 || !rows.Next() {
		return false, errDatabaseAdmission
	}
	v := rows.RawValues()
	if len(v) != 1 || len(v[0]) != 1 || v[0][0] != 't' && v[0][0] != 'f' {
		return false, errDatabaseAdmission
	}
	value := v[0][0] == 't'
	if rows.Next() || rows.Err() != nil || rows.CommandTag().String() != "SELECT 1" || p.conn.PgConn().TxStatus() != 'I' || !p.wire.complete() || ctx.Err() != nil {
		return false, errDatabaseAdmission
	}
	return value, nil
}

func backendRemainingMilliseconds(ctx context.Context) (int64, error) {
	if ctx == nil || ctx.Err() != nil {
		return 0, errDatabaseAdmission
	}
	d, ok := ctx.Deadline()
	if !ok {
		return 0, errDatabaseAdmission
	}
	ms := time.Until(d).Milliseconds()
	if ms > 5000 {
		ms = 5000
	}
	if ms < 1 {
		return 0, errDatabaseAdmission
	}
	return ms, nil
}
func backendTimeoutSQL(ms int64) (string, error) {
	if ms < 1 || ms > 5000 {
		return "", errDatabaseAdmission
	}
	value := strconv.FormatInt(ms, 10)
	return "SET statement_timeout = '" + value + "ms'; SET lock_timeout = '" + value + "ms';", nil
}
func (p *pgxDatabase) refreshTimeouts(ctx context.Context) error {
	ms, err := backendRemainingMilliseconds(ctx)
	if err != nil {
		return errDatabaseAdmission
	}
	sql, err := backendTimeoutSQL(ms)
	if err != nil || !p.wire.beginSettings() {
		return errDatabaseAdmission
	}
	results, err := p.conn.PgConn().Exec(ctx, sql).ReadAll()
	if err != nil || len(results) != 2 || ctx.Err() != nil || p.conn.PgConn().TxStatus() != 'I' || !p.wire.complete() {
		return errDatabaseAdmission
	}
	for _, r := range results {
		if r.Err != nil || r.CommandTag.String() != "SET" || len(r.Rows) != 0 || len(r.FieldDescriptions) != 0 {
			return errDatabaseAdmission
		}
	}
	return nil
}

func (p *pgxDatabase) tryLock(ctx context.Context) (value bool, result error) {
	p.operation.Lock()
	defer p.operation.Unlock()
	defer func() { p.failed = p.failed || result != nil || !value }()
	if p.lockTried || p.conn == nil {
		return false, errDatabaseAdmission
	}
	work, cancel, err := p.attempt(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		if result == nil && !p.finishAttempt(work) {
			value, result = false, errDatabaseAdmission
		}
		cancel()
	}()
	p.lockTried = true
	p.lockUncertain = true // Sending or decoding failure may still have acquired it.
	value, err = p.boolean(work, databaseLockSQL)
	if err != nil || ctx.Err() != nil || !p.credentials() {
		return false, errDatabaseAdmission
	}
	if !value {
		p.lockUncertain = false
		return false, errDatabaseBusy
	}
	p.lockUncertain = false
	p.locked = true
	if p.catalog != nil && p.catalog.begin(work) != nil {
		return false, errDatabaseAdmission
	}
	if p.closing.Load() {
		return false, errDatabaseAdmission
	}
	return true, nil
}

func (p *pgxDatabase) check(ctx context.Context) (result error) {
	p.operation.Lock()
	defer p.operation.Unlock()
	defer func() { p.failed = p.failed || result != nil }()
	if !p.locked {
		return errDatabaseAdmission
	}
	work, cancel, err := p.attempt(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if result == nil && !p.finishAttempt(work) {
			result = errDatabaseAdmission
		}
		cancel()
	}()
	valid, err := p.identity(work)
	if err != nil || !valid {
		return errDatabaseAdmission
	}
	valid, err = p.boolean(work, databaseHeldSQL)
	if err != nil || !valid || ctx.Err() != nil || !p.credentials() || p.closing.Load() {
		return errDatabaseAdmission
	}
	if p.catalog != nil && p.catalog.preuse(work) != nil {
		return errDatabaseAdmission
	}
	return nil
}

func (p *pgxDatabase) close(ctx context.Context) error {
	p.closeOnce.Do(func() {
		p.closing.Store(true)
		p.operation.Lock()
		defer p.operation.Unlock()
		if p.installation != nil && p.installation.close(ctx) != nil {
			p.closeErr = errDatabaseCleanup
			return
		}
		if p.exports != nil && p.exports.close(ctx) != nil {
			p.closeErr = errDatabaseCleanup
			return
		}
		if p.transactions != nil && p.transactions.close(ctx) != nil {
			// Unknown auxiliary outcome/cleanup cannot be turned into a positive
			// guard release. The child exits unconfirmed; the parent retains its
			// original lock/custody until process shutdown/recovery.
			p.closeErr = errDatabaseCleanup
			return
		}
		if p.catalog != nil && p.catalog.finish(ctx) != nil {
			p.closeErr = errDatabaseCleanup
			return // Retain the original guard/advisory lock on unknown cleanup.
		}
		if p.conn != nil {
			work, cancel, err := p.cleanupContext(ctx)
			if err != nil {
				work, cancel = context.WithCancel(context.Background())
				cancel() // No fresh cleanup budget after expiry/invalid context.
				p.closeErr = errDatabaseCleanup
			}
			// Renew only this bounded cleanup attempt within the original action
			// ceiling, including definite Busy paths which never held a lock.
			if work.Err() == nil && (p.transport == nil || !p.transport.begin(work)) {
				p.closeErr = errDatabaseCleanup
			}
			if p.locked || p.lockUncertain {
				// One positive release on the original session only. Local Close,
				// EOF and child Wait cannot substitute for an unknown unlock.
				if work.Err() != nil || !p.credentials() || p.transport == nil || !p.transport.begin(work) {
					p.closeErr = errDatabaseCleanup
				} else if released, e := p.boolean(work, databaseUnlockSQL); e != nil || !released {
					p.closeErr = errDatabaseCleanup
				} else {
					p.locked, p.lockUncertain = false, false
				}
			}
			if p.conn.Close(work) != nil {
				p.closeErr = errDatabaseCleanup
			}
			select {
			case <-p.conn.PgConn().CleanupDone():
			case <-work.Done():
				p.closeErr = errDatabaseCleanup
			}
			if work.Err() != nil || ctx == nil || ctx.Err() != nil || p.lifetime.Err() != nil {
				p.closeErr = errDatabaseCleanup
			}
			cancel()
		}
		p.dialMu.Lock()
		defer p.dialMu.Unlock()
		if p.transport != nil && p.transport.Close() != nil {
			p.closeErr = errDatabaseCleanup
		}
	})
	return p.closeErr
}

func (p *pgxDatabase) cleanupContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if !serviceSQLAllowed(ctx) || ctx == nil || ctx.Err() != nil || p.lifetime == nil || p.lifetime.Err() != nil {
		return nil, nil, errDatabaseCleanup
	}
	d, ok := ctx.Deadline()
	if !ok {
		return nil, nil, errDatabaseCleanup
	}
	base, stop := context.WithDeadline(p.lifetime, minTime(d, p.currentCeiling()))
	work, cancel, err := stepContext(base)
	if err != nil {
		stop()
		return nil, nil, errDatabaseCleanup
	}
	return work, func() { cancel(); stop() }, nil
}

// The fixed response shape is one non-NULL text bool. This pre-decode reader
// rejects forged field counts/lengths and caps complete frames before pgx's
// decoder or background prefetch can allocate from hostile declared counts.
type databaseFrames struct {
	mu                                                        sync.Mutex
	source                                                    io.Reader
	buf                                                       [5 + catalogwire.BodyBytes]byte
	start, end, received, frames                              int
	query, done, failed, auth, key, description, row, command bool
	setting                                                   bool
	setCommands                                               int
}

func (r *databaseFrames) complete() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.failed && r.done && r.start == r.end
}
func (r *databaseFrames) begin() bool {
	return r.prepare(false)
}
func (r *databaseFrames) beginSettings() bool {
	return r.prepare(true)
}
func (r *databaseFrames) prepare(setting bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed || !r.done || r.start != r.end {
		return false
	}
	r.query, r.done, r.description, r.row, r.command = true, false, false, false, false
	r.setting, r.setCommands = setting, 0
	return true
}
func (r *databaseFrames) Read(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed {
		return 0, errDatabaseAdmission
	}
	if len(b) == 0 {
		return 0, nil
	}
	if r.start == r.end {
		if r.done || r.frames >= catalogwire.Frames || !r.fill(r.buf[:5]) {
			r.failed = true
			return 0, errDatabaseAdmission
		}
		n := binary.BigEndian.Uint32(r.buf[1:5])
		if n < 4 || n > 4+catalogwire.BodyBytes || !r.fill(r.buf[5:5+int(n)-4]) || !r.accept(r.buf[0], r.buf[5:5+int(n)-4]) {
			r.failed = true
			return 0, errDatabaseAdmission
		}
		r.start, r.end = 0, 5+int(n)-4
		r.frames++
	}
	n := copy(b, r.buf[r.start:r.end])
	r.start += n
	return n, nil
}
func (r *databaseFrames) fill(b []byte) bool {
	if r.source == nil || len(b) > catalogwire.ReceiveBytes-r.received {
		return false
	}
	n, err := io.ReadFull(r.source, b)
	r.received += n
	return err == nil
}
func databaseCString(b []byte) ([]byte, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return nil, nil, false
	}
	return b[:i], b[i+1:], true
}
func (r *databaseFrames) accept(kind byte, b []byte) bool {
	if kind == 'S' {
		key, tail, ok := databaseCString(b)
		if !ok || len(key) == 0 || !utf8.Valid(key) {
			return false
		}
		value, tail, ok := databaseCString(tail)
		return ok && len(tail) == 0 && utf8.Valid(value) && r.auth
	}
	if !r.query {
		switch kind {
		case 'R':
			if r.auth || len(b) != 4 || binary.BigEndian.Uint32(b) != 0 {
				return false
			}
			r.auth = true
			return true
		case 'K':
			if !r.auth || r.key || len(b) != 8 || binary.BigEndian.Uint32(b) == 0 || binary.BigEndian.Uint32(b) > 2147483647 {
				return false
			}
			r.key = true
			return true
		case 'Z':
			if !r.auth || !r.key || len(b) != 1 || b[0] != 'I' {
				return false
			}
			r.done = true
			return true
		default:
			return false
		}
	}
	if r.setting {
		if kind == 'C' && r.setCommands < 2 && bytes.Equal(b, []byte("SET\x00")) {
			r.setCommands++
			return true
		}
		if kind == 'Z' && r.setCommands == 2 && len(b) == 1 && b[0] == 'I' {
			r.done = true
			return true
		}
		return false
	}
	switch kind {
	case 'T':
		if r.description || len(b) < 2 || binary.BigEndian.Uint16(b) != 1 {
			return false
		}
		name, tail, ok := databaseCString(b[2:])
		if !ok || string(name) != "ok" || len(tail) != 18 || binary.BigEndian.Uint32(tail[:4]) != 0 || binary.BigEndian.Uint16(tail[4:6]) != 0 || binary.BigEndian.Uint32(tail[6:10]) != 16 || binary.BigEndian.Uint16(tail[10:12]) != 1 || binary.BigEndian.Uint32(tail[12:16]) != 0xffffffff || binary.BigEndian.Uint16(tail[16:18]) != 0 {
			return false
		}
		r.description = true
		return true
	case 'D':
		if !r.description || r.row || r.command || len(b) != 7 || binary.BigEndian.Uint16(b) != 1 || binary.BigEndian.Uint32(b[2:6]) != 1 || b[6] != 't' && b[6] != 'f' {
			return false
		}
		r.row = true
		return true
	case 'C':
		if !r.row || r.command || !bytes.Equal(b, []byte("SELECT 1\x00")) {
			return false
		}
		r.command = true
		return true
	case 'Z':
		if !r.command || len(b) != 1 || b[0] != 'I' {
			return false
		}
		r.done = true
		return true
	default:
		return false
	}
}

// This wrapper joins its own original socket calls only; private pgx goroutines
// are contained by the actual child process, never certified by these counters.
type databaseTransport struct {
	raw                             net.Conn
	mu, readMu, writeMu, deadlineMu sync.Mutex
	calls                           sync.WaitGroup
	closing                         bool
	closeOnce                       sync.Once
	closeErr                        error
	rx, tx                          int
	ceiling, limit                  time.Time
	transaction                     bool
	frames                          *transactionFrames
	guard                           *databaseFrames
	phase                           *servicephase.Context
}

func (t *databaseTransport) begin(ctx context.Context) bool {
	d, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return false
	}
	t.mu.Lock()
	if t.closing {
		t.mu.Unlock()
		return false
	}
	ceiling, ok := t.currentCeiling()
	if !ok || ceiling.IsZero() {
		t.mu.Unlock()
		return false
	}
	t.limit = minTime(d, ceiling)
	limit := t.limit
	t.mu.Unlock()
	return t.SetDeadline(limit) == nil
}
func (t *databaseTransport) idle() bool {
	t.mu.Lock()
	ceiling, ok := t.currentCeiling()
	if t.closing || !ok {
		t.mu.Unlock()
		return false
	}
	t.limit = ceiling
	t.mu.Unlock()
	return t.SetDeadline(ceiling) == nil
}
func (t *databaseTransport) currentCeiling() (time.Time, bool) {
	if t.phase != nil {
		p, _, d, ok := t.phase.Snapshot()
		return d, ok && (p == servicephase.Idle || time.Now().Before(d))
	}
	return t.ceiling, time.Now().Before(t.ceiling)
}
func (t *databaseTransport) start() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return false
	}
	t.calls.Add(1)
	return true
}
func (t *databaseTransport) Read(b []byte) (int, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	if !t.start() {
		return 0, errDatabaseAdmission
	}
	defer t.calls.Done()
	if len(b) == 0 {
		return 0, nil
	}
	if t.guard != nil {
		return t.guard.Read(b)
	}
	if t.transaction {
		if t.frames == nil {
			return 0, errDatabaseAdmission
		}
		// Validate before pgx's background reader can retain a byte. It cannot
		// prefetch an unvalidated response into a later statement's profile.
		return t.frames.Read(b)
	}
	return t.readRaw(b)
}

// Called only under the original transport readMu/call lifetime. The private
// framer uses this reader for raw I/O without recursively entering Read.
type transactionRawReader struct{ transport *databaseTransport }

func (r transactionRawReader) Read(b []byte) (int, error) { return r.transport.readRaw(b) }

func (t *databaseTransport) readRaw(b []byte) (int, error) {
	cap := catalogwire.ReceiveBytes
	if t.transaction {
		cap = transactionResultBytes
	}
	if len(b) > cap-t.rx {
		b = b[:cap-t.rx]
	}
	if len(b) == 0 {
		return 0, errDatabaseAdmission
	}
	n, e := t.raw.Read(b)
	if n < 0 || n > len(b) {
		return 0, errDatabaseAdmission
	}
	t.rx += n
	if n == 0 && e == nil {
		return 0, errDatabaseAdmission
	}
	return n, e
}
func (t *databaseTransport) Write(b []byte) (int, error) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if !t.start() {
		return 0, errDatabaseAdmission
	}
	defer t.calls.Done()
	if len(b) == 0 {
		return 0, nil
	}
	cap := databaseSendBytes
	if t.transaction {
		cap = 1024 * 1024
	}
	if len(b) > cap-t.tx {
		return 0, errDatabaseAdmission
	}
	n, e := t.raw.Write(b)
	if n < 0 || n > len(b) {
		return 0, errDatabaseAdmission
	}
	t.tx += n
	if n != len(b) && e == nil {
		return n, errDatabaseAdmission
	}
	return n, e
}
func (t *databaseTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closing = true
		t.mu.Unlock()
		if t.raw.Close() != nil {
			t.closeErr = errDatabaseCleanup
		}
		t.calls.Wait()
	})
	return t.closeErr
}
func (t *databaseTransport) LocalAddr() net.Addr  { return t.raw.LocalAddr() }
func (t *databaseTransport) RemoteAddr() net.Addr { return t.raw.RemoteAddr() }
func (t *databaseTransport) set(d time.Time, fn func(time.Time) error) error {
	if !t.start() {
		return errDatabaseAdmission
	}
	defer t.calls.Done()
	t.deadlineMu.Lock()
	defer t.deadlineMu.Unlock()
	t.mu.Lock()
	limit := t.limit
	t.mu.Unlock()
	if d.IsZero() || d.After(limit) {
		d = limit
	}
	if fn(d) != nil {
		return errDatabaseAdmission
	}
	return nil
}
func (t *databaseTransport) SetDeadline(d time.Time) error { return t.set(d, t.raw.SetDeadline) }
func (t *databaseTransport) SetReadDeadline(d time.Time) error {
	return t.set(d, t.raw.SetReadDeadline)
}
func (t *databaseTransport) SetWriteDeadline(d time.Time) error {
	return t.set(d, t.raw.SetWriteDeadline)
}

var _ net.Conn = (*databaseTransport)(nil)
