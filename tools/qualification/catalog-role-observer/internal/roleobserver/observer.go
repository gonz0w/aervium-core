// SPDX-License-Identifier: BSD-3-Clause
// Package roleobserver implements an isolated qualification driver component.
// Supplied owned sockets/output and nil return are not native fixture, process,
// peer, server or OS-absence authority. There is no native executable constructor.
package roleobserver

import (
	"context"
	"errors"
	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"github.com/gonz0w/aervium-core/internal/catalogwire"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/jackc/pgx/v5/pgproto3"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var errObservation = errors.New("observer observation rejected")
var errQuery = errors.New("observer query incomplete")
var errCleanup = errors.New("observer cleanup unconfirmed")

const socket = "/var/run/aervium-schema-fixture/.s.PGSQL.55434"

type connection struct {
	closeOnce         sync.Once
	closeErr          error
	ctx               context.Context
	mu                sync.Mutex
	used              bool
	denied, frontends int
	bounded           *boundedConn
	guard             *guard
	conn              *pgx.Conn
	lastMS            int64
}

func environment() bool {
	wanted := map[string]string{"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
	if len(os.Environ()) != 3 {
		return false
	}
	for _, v := range os.Environ() {
		k, x, ok := strings.Cut(v, "=")
		if !ok || wanted[k] != x {
			return false
		}
		delete(wanted, k)
	}
	return len(wanted) == 0
}
func config(ctx context.Context, raw net.Conn) (*pgx.ConnConfig, *connection, error) {
	c := &connection{ctx: ctx, lastMS: 5000}
	if ctx == nil || ctx.Err() != nil || raw == nil || os.Geteuid() == 0 || !environment() {
		return nil, c, errObservation
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return nil, c, errObservation
	}
	transport, e := catalogwire.Wrap(ctx, raw)
	if transport != nil {
		c.bounded = &boundedConn{Transport: transport}
	}
	if e != nil {
		return nil, c, errObservation
	}
	dsn := "host=/var/run/aervium-schema-fixture port=55434 database=aervium_fixture user=postgres sslmode=disable passfile=/dev/null target_session_attrs=any require_auth=none min_protocol_version=3.0 max_protocol_version=3.0 statement_cache_capacity=0 description_cache_capacity=0 default_query_exec_mode=simple_protocol"
	keys := []string{"host", "port", "database", "user", "sslmode", "passfile", "target_session_attrs", "require_auth", "min_protocol_version", "max_protocol_version", "statement_cache_capacity", "description_cache_capacity", "default_query_exec_mode"}
	cfg, e := pgx.ParseConfigWithOptions(dsn, pgx.ParseConfigOptions{ParseConfigOptions: pgconn.ParseConfigOptions{ConnStringAllowedKeys: keys}})
	if e != nil || cfg.Host != "/var/run/aervium-schema-fixture" || cfg.Port != 55434 || cfg.Database != "aervium_fixture" || cfg.User != "postgres" || cfg.Password != "" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || len(cfg.RuntimeParams) != 0 || cfg.RequireAuth != "none" || cfg.MinProtocolVersion != "3.0" || cfg.MaxProtocolVersion != "3.0" || cfg.StatementCacheCapacity != 0 || cfg.DescriptionCacheCapacity != 0 || cfg.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		return nil, c, errObservation
	}
	cfg.RuntimeParams = map[string]string{"client_encoding": "UTF8", "standard_conforming_strings": "on", "search_path": "pg_catalog", "TimeZone": "UTC", "DateStyle": "ISO, YMD", "application_name": "aervium-role-observer-v1", "default_transaction_read_only": "on", "statement_timeout": "5000", "lock_timeout": "5000"}
	cfg.Tracer = nil
	cfg.AfterConnect = nil
	cfg.AfterNetConnect = nil
	cfg.ValidateConnect = nil
	cfg.OnNotice = nil
	cfg.OnNotification = nil
	cfg.OnPgError = nil
	cfg.OAuthTokenProvider = nil
	cfg.LookupFunc = func(context.Context, string) ([]string, error) { return nil, errObservation }
	cfg.DialFunc = func(_ context.Context, network, address string) (net.Conn, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.used || network != "unix" || address != socket || ctx.Err() != nil {
			c.denied++
			return nil, errQuery
		}
		c.used = true
		return c.bounded, nil
	}
	cfg.MaxProtocolMessageBodyLen = BodyBytes
	cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.frontends++
		if c.frontends != 1 {
			r = rejectReader{}
		} else {
			c.guard = &guard{source: r}
			r = c.guard
		}
		f := pgproto3.NewFrontend(r, w)
		f.SetMaxBodyLen(BodyBytes)
		return f
	}
	cfg.BuildContextWatcherHandler = func(p *pgconn.PgConn) ctxwatch.Handler {
		return &pgconn.DeadlineContextWatcherHandler{Conn: p.Conn(), DeadlineDelay: 0}
	}
	return cfg, c, nil
}

type rejectReader struct{}

func (rejectReader) Read([]byte) (int, error) { return 0, errObservation }
func (c *connection) close() error {
	c.closeOnce.Do(func() { c.closeErr = c.closeResources() })
	return c.closeErr
}
func (c *connection) closeResources() error {
	failed := false
	if c.conn != nil {
		if c.conn.Close(c.ctx) != nil {
			failed = true
		}
		select {
		case <-c.conn.PgConn().CleanupDone():
		case <-c.ctx.Done():
			failed = true
		}
	}
	if c.bounded != nil {
		if c.bounded.Close() != nil || c.bounded.Err() != nil {
			failed = true
		}
	}
	if c.bounded != nil && c.guard != nil {
		// Transport.Close joins underlying I/O. Also join the wrapper's tail,
		// where driver background prefetch updates its tighter observer count.
		c.bounded.readMu.Lock()
		if c.bounded.rx != c.guard.bytes {
			failed = true
		}
		c.bounded.readMu.Unlock()
	}
	c.mu.Lock()
	if c.denied != 0 || c.frontends > 1 || c.conn != nil && (!c.used || c.frontends != 1) {
		failed = true
	}
	c.mu.Unlock()
	if failed || c.ctx == nil || c.ctx.Err() != nil {
		return errCleanup
	}
	return nil
}
func (c *connection) control(sql, tag string, count int, status byte) error {
	if c.ctx.Err() != nil {
		return errQuery
	}
	results, e := c.conn.PgConn().Exec(c.ctx, sql).ReadAll()
	if e != nil || len(results) != count || c.ctx.Err() != nil || c.conn.PgConn().TxStatus() != status {
		return errQuery
	}
	for _, r := range results {
		if r.Err != nil || r.CommandTag.String() != tag || len(r.Rows) != 0 || len(r.FieldDescriptions) != 0 {
			return errObservation
		}
	}
	return nil
}
func (c *connection) timeout(local bool) error {
	d, ok := c.ctx.Deadline()
	if !ok || c.ctx.Err() != nil {
		return errQuery
	}
	ms := min(time.Until(d).Milliseconds(), c.lastMS)
	if ms <= 0 {
		return errQuery
	}
	c.lastMS = ms
	prefix, status := "SET ", byte('I')
	if local {
		prefix = "SET LOCAL "
		status = 'T'
	}
	text := strconv.FormatInt(ms, 10)
	return c.control(prefix+"statement_timeout = '"+text+"ms'; "+prefix+"lock_timeout = '"+text+"ms';", "SET", 2, status)
}
func emit(ctx context.Context, out io.Writer, v map[string]any) error {
	if ctx.Err() != nil {
		return errCleanup
	}
	d, ok := ctx.Deadline()
	if !ok || !time.Now().Before(d) {
		return errCleanup
	}
	b, e := catalogbytes.Encode(v, catalogbytes.Limits{Bytes: 512, Depth: 2, Nodes: 8, Container: 2, String: 32})
	if e != nil {
		return errObservation
	}
	n, e := out.Write(b)
	if e != nil || n != len(b) || ctx.Err() != nil || !time.Now().Before(d) {
		return errQuery
	}
	return nil
}

// Observe consumes one already exclusively owned raw socket and the original
// <=five-second context. Native acquisition/authentication is a separate trust
// boundary and remains unimplemented. Input PID only selects the reviewed query;
// it cannot establish worker/target/fixture authority. All errors are fixed and
// suppress closed; parent Wait/EOF/server/observer/fixture proof remains required.
func Observe(ctx context.Context, pid int64, raw net.Conn, out io.Writer) (err error) {
	cfg, c, e := config(ctx, raw)
	defer func() {
		if c.bounded == nil && raw != nil {
			if raw.Close() != nil {
				err = errCleanup
			}
		} else if c.close() != nil {
			err = errCleanup
		}
	}()
	sql, e2 := absenceSQL(pid)
	if e != nil || e2 != nil || out == nil {
		return errObservation
	}
	c.conn, e = pgx.ConnectConfig(ctx, cfg)
	if e != nil {
		return errQuery
	}
	if c.timeout(false) != nil || c.control("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;", "BEGIN", 1, 'T') != nil || c.timeout(true) != nil {
		return errQuery
	}
	ownPID := int64(c.conn.PgConn().PID())
	if ownPID <= 0 || ownPID > 2147483647 || ownPID == pid {
		return errObservation
	}
	if emit(ctx, out, map[string]any{"backend_pid": ownPID, "kind": "ready"}) != nil {
		return errQuery
	}
	rows, e := c.conn.Query(ctx, sql)
	if e != nil {
		return errQuery
	}
	fields := rows.FieldDescriptions()
	valid := len(fields) == 1 && fields[0].Name == "backend_present" && fields[0].DataTypeOID == 16 && fields[0].Format == 0 && rows.Next()
	if valid {
		values := rows.RawValues()
		valid = len(values) == 1 && string(values[0]) == "f" && !rows.Next()
	}
	rows.Close()
	if !valid || rows.Err() != nil || rows.CommandTag().String() != "SELECT 1" || ctx.Err() != nil {
		return errObservation
	}
	if emit(ctx, out, map[string]any{"backend_present": false, "kind": "absent"}) != nil || c.timeout(true) != nil || c.control("ROLLBACK;", "ROLLBACK", 1, 'I') != nil || c.guard == nil || !c.guard.complete() {
		return errQuery
	}
	if c.close() != nil {
		return errCleanup
	}
	return emit(ctx, out, map[string]any{"kind": "closed"})
}
