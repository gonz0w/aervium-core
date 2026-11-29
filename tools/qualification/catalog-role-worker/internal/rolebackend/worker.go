// SPDX-License-Identifier: BSD-3-Clause

// Package rolebackend is the isolated qualification worker, never a product
// driver. Its caller owns original launch timing, peer/source/target authority
// and process/server/observer cleanup; driver close alone cannot establish them.
package rolebackend

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogwire"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/jackc/pgx/v5/pgproto3"
)

var errObservation = errors.New("protected-role worker observation rejected")
var errQuery = errors.New("protected-role worker query incomplete")
var errCleanup = errors.New("protected-role worker cleanup unconfirmed")

const socket = "/var/run/aervium-schema-fixture/.s.PGSQL.55434"

//go:embed b00.sql
var snapshot string
var columns = [][]string{
	{"read_only", "repeatable_read", "client_encoding", "standard_strings", "search_path", "timezone", "datestyle", "statement_timeout", "lock_timeout"},
	{"peer", "identity_equal", "target_equal", "version_equal", "target_count"},
	{"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent"},
	{"forbidden_membership"}, {"forbidden_setting"},
}
var kinds = []string{"bbbbbbbbb", "sbbbi", "sbbbbbbbibb", "b", "b"}
var caps = []int{2, 2, 5, 1, 1}
var limits = catalogbytes.Limits{Bytes: 4096, Depth: 3, Nodes: 64, Container: 11, String: 28}

// Only this fixed target may be dialed. This private test seam supplies a raw
// socket, not a caller-selected DSN/SQL/configuration or product callback.
type dialFunc func(context.Context, string, string) (net.Conn, error)
type connection struct {
	mu        sync.Mutex
	used      bool
	denied    int
	transport *catalogwire.Transport
	guard     *catalogwire.Reader
	full      bool
	frontends int
	conn      *pgx.Conn
	ctx       context.Context
	lastMS    int64
	closeOnce sync.Once
	closeErr  error
}

func environment() bool {
	wanted := map[string]string{"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
	entries := os.Environ()
	if len(entries) != 3 {
		return false
	}
	for _, v := range entries {
		key, val, ok := strings.Cut(v, "=")
		if !ok || wanted[key] != val {
			return false
		}
		delete(wanted, key)
	}
	return len(wanted) == 0
}
func config(ctx context.Context, peer string, dial dialFunc) (*pgx.ConnConfig, *connection, error) {
	return configProfile(ctx, peer, dial, false)
}
func configProfile(ctx context.Context, peer string, dial dialFunc, full bool) (*pgx.ConnConfig, *connection, error) {
	c := &connection{ctx: ctx, lastMS: 5000, full: full}
	if !environment() || os.Geteuid() == 0 || (peer != "aervium_runtime" && peer != "aervium_migrator") || ctx == nil || ctx.Err() != nil || dial == nil {
		return nil, c, errObservation
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return nil, c, errObservation
	}
	dsn := "host=/var/run/aervium-schema-fixture port=55434 database=aervium_fixture user=" + peer + " sslmode=disable passfile=/dev/null target_session_attrs=any require_auth=none min_protocol_version=3.0 max_protocol_version=3.0 statement_cache_capacity=0 description_cache_capacity=0 default_query_exec_mode=simple_protocol"
	keys := []string{"host", "port", "database", "user", "sslmode", "passfile", "target_session_attrs", "require_auth", "min_protocol_version", "max_protocol_version", "statement_cache_capacity", "description_cache_capacity", "default_query_exec_mode"}
	cfg, err := pgx.ParseConfigWithOptions(dsn, pgx.ParseConfigOptions{ParseConfigOptions: pgconn.ParseConfigOptions{ConnStringAllowedKeys: keys}})
	if err != nil {
		return nil, c, errObservation
	}
	if cfg.Host != "/var/run/aervium-schema-fixture" || cfg.Port != 55434 || cfg.Database != "aervium_fixture" || cfg.User != peer || cfg.Password != "" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || len(cfg.RuntimeParams) != 0 || cfg.RequireAuth != "none" || cfg.MinProtocolVersion != "3.0" || cfg.MaxProtocolVersion != "3.0" || cfg.StatementCacheCapacity != 0 || cfg.DescriptionCacheCapacity != 0 || cfg.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		return nil, c, errObservation
	}
	cfg.RuntimeParams = map[string]string{"client_encoding": "UTF8", "standard_conforming_strings": "on", "search_path": "pg_catalog", "TimeZone": "UTC", "DateStyle": "ISO, YMD", "application_name": "aervium-role-fixture-v1", "default_transaction_read_only": "on", "statement_timeout": "5000", "lock_timeout": "5000"}
	cfg.TLSConfig = nil
	cfg.Fallbacks = nil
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
		raw, dialErr := dial(ctx, "unix", socket)
		if raw == nil {
			return nil, errQuery
		}
		var guarded *catalogwire.Transport
		var wrapErr error
		if full {
			guarded, wrapErr = catalogwire.WrapFull(ctx, raw)
		} else {
			guarded, wrapErr = catalogwire.Wrap(ctx, raw)
		}
		c.transport = guarded
		if dialErr != nil || wrapErr != nil {
			return guarded, errQuery
		}
		return guarded, nil
	}
	cfg.MaxProtocolMessageBodyLen = catalogwire.BodyBytes
	if full {
		cfg.MaxProtocolMessageBodyLen = catalogwire.FullBodyBytes
	}
	cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.frontends++
		if c.frontends != 1 {
			r = rejectedReader{}
		} else {
			if !full {
				c.guard = catalogwire.NewReader(r)
				r = c.guard
			}
		}
		f := pgproto3.NewFrontend(r, w)
		if full {
			f.SetMaxBodyLen(catalogwire.FullBodyBytes)
		} else {
			f.SetMaxBodyLen(catalogwire.BodyBytes)
		}
		return f
	}
	cfg.BuildContextWatcherHandler = func(p *pgconn.PgConn) ctxwatch.Handler {
		return &pgconn.DeadlineContextWatcherHandler{Conn: p.Conn(), DeadlineDelay: 0}
	}
	return cfg, c, nil
}

type rejectedReader struct{}

func (rejectedReader) Read([]byte) (int, error) { return 0, errObservation }

func (c *connection) timeout(local bool) (int64, error) {
	d, ok := c.ctx.Deadline()
	if !ok || c.ctx.Err() != nil {
		return 0, errQuery
	}
	ms := time.Until(d).Milliseconds()
	if ms > c.lastMS {
		ms = c.lastMS
	}
	if ms <= 0 {
		return 0, errQuery
	}
	c.lastMS = ms
	prefix := "SET "
	status := byte('I')
	if local {
		prefix = "SET LOCAL "
		status = 'T'
	}
	text := strconv.FormatInt(ms, 10)
	sql := prefix + "statement_timeout = '" + text + "ms'; " + prefix + "lock_timeout = '" + text + "ms';"
	return ms, c.control(sql, "SET", 2, status)
}
func (c *connection) control(sql string, tag string, count int, status byte) error {
	if c.ctx.Err() != nil {
		return errQuery
	}
	results, err := c.conn.PgConn().Exec(c.ctx, sql).ReadAll()
	if err != nil || len(results) != count || c.ctx.Err() != nil || c.conn.PgConn().TxStatus() != status {
		return errQuery
	}
	for _, r := range results {
		if r.Err != nil || r.CommandTag.String() != tag || len(r.Rows) != 0 || len(r.FieldDescriptions) != 0 {
			return errObservation
		}
	}
	return nil
}
func known(s string) bool {
	return s == "aervium_runtime" || s == "aervium_migrator" || s == "aervium_storage_owner" || s == "aervium_bookkeeping_executor"
}
func convert(raw [][]byte, index int) ([]any, error) {
	if index < 0 || index >= len(columns) || len(raw) != len(columns[index]) {
		return nil, errObservation
	}
	values := make([]any, len(raw))
	for i, b := range raw {
		if b == nil {
			if kinds[index][i] != 's' {
				return nil, errObservation
			}
			continue
		}
		if len(b) > 28 {
			return nil, errObservation
		}
		switch kinds[index][i] {
		case 's':
			s := string(b)
			if !known(s) {
				return nil, errObservation
			}
			values[i] = s
		case 'b':
			if string(b) != "t" && string(b) != "f" {
				return nil, errObservation
			}
			values[i] = string(b) == "t"
		case 'i':
			bits := 64
			if index == 2 {
				bits = 32
			}
			n, err := strconv.ParseInt(string(b), 10, bits)
			if err != nil || strconv.FormatInt(n, 10) != string(b) {
				return nil, errObservation
			}
			values[i] = n
		}
	}
	return values, nil
}

type output struct {
	w             io.Writer
	bytes, frames int
	failed        bool
}

func (o *output) emit(value map[string]any) error {
	if o.failed || o.frames >= 32 {
		return errQuery
	}
	b, err := catalogbytes.Encode(value, limits)
	if err != nil || len(b) > 16384-o.bytes {
		o.failed = true
		return errObservation
	}
	n, err := o.w.Write(b)
	if n != len(b) || err != nil {
		o.failed = true
		return errQuery
	}
	o.frames++
	o.bytes += n
	return nil
}
func (c *connection) query(sql string, index int, o *output) error {
	rows, err := c.conn.Query(c.ctx, sql, pgx.QueryExecModeSimpleProtocol)
	if rows != nil {
		defer rows.Close()
	}
	if err != nil || rows == nil {
		return errQuery
	}
	fields := rows.FieldDescriptions()
	if len(fields) != len(columns[index]) {
		return errObservation
	}
	cols := make([]any, len(fields))
	for i, f := range fields {
		if f.Name != columns[index][i] {
			return errObservation
		}
		cols[i] = f.Name
	}
	if index != 0 {
		if err := o.emit(map[string]any{"columns": cols, "kind": "columns"}); err != nil {
			return err
		}
	}
	count := 0
	for rows.Next() {
		if count >= caps[index] {
			return errObservation
		}
		count++
		values, err := convert(rows.RawValues(), index)
		if err != nil {
			return err
		}
		if index == 0 {
			for _, v := range values {
				if v != true {
					return errObservation
				}
			}
		} else if err := o.emit(map[string]any{"cells": values, "kind": "row"}); err != nil {
			return err
		}
	}
	rows.Close()
	if rows.Err() != nil || c.ctx.Err() != nil || c.conn.PgConn().TxStatus() != 'T' || rows.CommandTag().String() != "SELECT "+strconv.Itoa(count) {
		return errQuery
	}
	if index == 0 {
		if count != 1 {
			return errObservation
		}
		return nil
	}
	return o.emit(map[string]any{"kind": "end"})
}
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
	if c.transport != nil {
		if c.transport.Close() != nil || c.transport.Err() != nil {
			failed = true
		}
	}
	if failed || c.ctx == nil || c.ctx.Err() != nil {
		return errCleanup
	}
	return nil
}

// Run runs one private attempt with a context created before launch, exact
// environment and fixed peer. Commands must be ordered 0123C followed by EOF;
// stdin/stdout must have the original deadline enforced by the subprocess entry.
// Run returns only fixed errors and emits no raw diagnostics. A normal closed
// marker proves only this driver boundary; parent Wait/pipe/server/observer
// verification remains mandatory before any artifact can be admitted.
func Run(ctx context.Context, peer string, commands io.Reader, stdout io.Writer) error {
	return run(ctx, peer, commands, stdout, (&net.Dialer{}).DialContext)
}
func run(ctx context.Context, peer string, commands io.Reader, stdout io.Writer, dial dialFunc) (err error) {
	o := &output{w: stdout}
	cfg, c, err := config(ctx, peer, dial)
	if commands == nil || stdout == nil {
		return errObservation
	}
	defer func() {
		cleanup := c.close()
		if cleanup != nil {
			err = errCleanup
		}
		if err != nil {
			code := "observation"
			if err == errQuery {
				code = "query"
			}
			if err == errCleanup {
				code = "cleanup"
			}
			_ = o.emit(map[string]any{"code": code, "kind": "error"})
		}
	}()
	if err != nil {
		return err
	}
	c.conn, err = pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return errQuery
	}
	if _, err = c.timeout(false); err != nil {
		return err
	}
	if err = c.control("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;", "BEGIN", 1, 'T'); err != nil {
		return err
	}
	ms, err := c.timeout(true)
	if err != nil {
		return err
	}
	if err = c.query(strings.Replace(snapshot, "<remaining_ms>", strconv.FormatInt(ms, 10), 1), 0, o); err != nil {
		return err
	}
	pid := c.conn.PgConn().PID()
	if pid == 0 || pid > 2147483647 {
		return errObservation
	}
	if err = o.emit(map[string]any{"backend_pid": int64(pid), "kind": "ready"}); err != nil {
		return err
	}
	for i := 0; i < 4; i++ {
		var command [1]byte
		expected := [...]byte{'0', '1', '2', '3'}
		if ctx.Err() != nil {
			return errQuery
		}
		n, e := commands.Read(command[:])
		if n != 1 || e != nil || command[0] != expected[i] {
			return errQuery
		}
		if _, err = c.timeout(true); err != nil {
			return err
		}
		sql, ok := catalogroles.QueryText(i)
		if !ok {
			return errObservation
		}
		if err = c.query(sql, i+1, o); err != nil {
			return err
		}
	}
	var command [1]byte
	n, e := commands.Read(command[:])
	if n != 1 || e != nil || command[0] != 'C' {
		return errQuery
	}
	n, e = commands.Read(command[:])
	if n != 0 || e != io.EOF {
		return errQuery
	}
	if _, err = c.timeout(true); err != nil {
		return err
	}
	if err = c.control("ROLLBACK;", "ROLLBACK", 1, 'I'); err != nil {
		return err
	}
	if c.guard == nil || !c.guard.Complete() {
		return errQuery
	}
	if err = c.close(); err != nil {
		return err
	}
	return o.emit(map[string]any{"kind": "closed"})
}
