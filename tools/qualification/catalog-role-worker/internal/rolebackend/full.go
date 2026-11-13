// SPDX-License-Identifier: BSD-3-Clause
package rolebackend

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
	"github.com/jackc/pgx/v5"
)

var fullLimits = catalogbytes.Limits{Bytes: catalogworker.FullFrameBytes, Depth: 3, Nodes: 256, Container: 64, String: 32768}

type fullOutput struct {
	w             io.Writer
	bytes, frames int
	failed        bool
}

func (o *fullOutput) emit(value map[string]any) error {
	if o.failed || o.frames >= catalogworker.FullFrameCount {
		return errQuery
	}
	b, e := catalogbytes.Encode(value, fullLimits)
	if e != nil || len(b) > catalogworker.FullOutputBytes-o.bytes {
		o.failed = true
		return errObservation
	}
	n, e := o.w.Write(b)
	if n != len(b) || e != nil {
		o.failed = true
		return errQuery
	}
	o.bytes += n
	o.frames++
	return nil
}
func fullConvert(raw [][]byte, q catalogscope.QuerySpec) ([]any, error) {
	if len(raw) != len(q.Columns) {
		return nil, errObservation
	}
	out := make([]any, len(raw))
	for i, b := range raw {
		c := q.Columns[i]
		if b == nil {
			if !c.Nullable {
				return nil, errObservation
			}
			continue
		}
		if len(b) > c.MaxBytes {
			return nil, errObservation
		}
		switch c.OID {
		case 25:
			for _, v := range b {
				if v < 32 || v > 126 {
					return nil, errObservation
				}
			}
			if strings.HasSuffix(c.Name, "_hex") {
				if len(b)%2 != 0 {
					return nil, errObservation
				}
				for _, v := range b {
					if !(v >= '0' && v <= '9' || v >= 'a' && v <= 'f') {
						return nil, errObservation
					}
				}
			}
			out[i] = string(b)
		case 16:
			if string(b) != "t" && string(b) != "f" {
				return nil, errObservation
			}
			out[i] = string(b) == "t"
		case 20:
			n, e := strconv.ParseInt(string(b), 10, 64)
			if e != nil || strconv.FormatInt(n, 10) != string(b) {
				return nil, errObservation
			}
			out[i] = n
		default:
			return nil, errObservation
		}
	}
	return out, nil
}
func (c *connection) fullQuery(q catalogscope.QuerySpec, o *fullOutput) error {
	rows, e := c.conn.Query(c.ctx, q.SQL, pgx.QueryExecModeSimpleProtocol)
	if rows != nil {
		defer rows.Close()
	}
	if e != nil || rows == nil {
		return errQuery
	}
	fields := rows.FieldDescriptions()
	if len(fields) != len(q.Columns) {
		return errObservation
	}
	names := make([]any, len(fields))
	for i, f := range fields {
		col := q.Columns[i]
		if f.Name != col.Name || f.DataTypeOID != col.OID || f.Format != 0 {
			return errObservation
		}
		names[i] = f.Name
	}
	if o.emit(map[string]any{"kind": "columns", "columns": names}) != nil {
		return errQuery
	}
	count := 0
	for rows.Next() {
		if c.ctx.Err() != nil || count >= q.MaxRows {
			return errQuery
		}
		count++
		v, e := fullConvert(rows.RawValues(), q)
		if e != nil {
			return e
		}
		if e = o.emit(map[string]any{"kind": "row", "cells": v}); e != nil {
			return e
		}
	}
	rows.Close()
	if rows.Err() != nil || c.ctx.Err() != nil || c.conn.PgConn().TxStatus() != 'T' || rows.CommandTag().String() != "SELECT "+strconv.Itoa(count) {
		return errQuery
	}
	return o.emit(map[string]any{"kind": "end"})
}

// RunFull is the distinct fixed profile2 qualification entry. It never consults
// product native expectations or enables product use. The same original peer,
// socket, environment, readonly RR and cleanup/observer obligations apply.
func RunFull(ctx context.Context, peer string, commands io.Reader, stdout io.Writer) error {
	return runFull(ctx, peer, commands, stdout, (&net.Dialer{}).DialContext)
}
func runFull(ctx context.Context, peer string, commands io.Reader, stdout io.Writer, dial dialFunc) (err error) {
	o := &fullOutput{w: stdout}
	cfg, c, err := configProfile(ctx, peer, dial, true)
	if commands == nil || stdout == nil {
		return errObservation
	}
	defer func() {
		if c.close() != nil {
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
			_ = o.emit(map[string]any{"kind": "error", "code": code})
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
	if err = c.query(strings.Replace(snapshot, "<remaining_ms>", strconv.FormatInt(ms, 10), 1), 0, &output{w: stdout}); err != nil {
		return err
	}
	pid := c.conn.PgConn().PID()
	if pid == 0 || pid > 2147483647 {
		return errObservation
	}
	if err = o.emit(map[string]any{"kind": "ready", "backend_pid": int64(pid), "profile": int64(2)}); err != nil {
		return err
	}
	for i := 0; i < catalogworker.FullQueries; i++ {
		want, _ := catalogworker.FullCommand(i)
		var command [2]byte
		n, e := io.ReadFull(commands, command[:])
		if n != len(want) || e != nil || command[0] != want[0] || command[1] != want[1] || ctx.Err() != nil {
			return errQuery
		}
		if _, err = c.timeout(true); err != nil {
			return err
		}
		q, ok := catalogscope.FullQuerySpec(i, false)
		if !ok {
			return errObservation
		}
		if err = c.fullQuery(q, o); err != nil {
			return err
		}
	}
	var last [1]byte
	n, e := commands.Read(last[:])
	if n != 1 || e != nil || last[0] != 'C' {
		return errQuery
	}
	n, e = commands.Read(last[:])
	if n != 0 || e != io.EOF {
		return errQuery
	}
	if _, err = c.timeout(true); err != nil {
		return err
	}
	if err = c.control("ROLLBACK;", "ROLLBACK", 1, 'I'); err != nil {
		return err
	}
	if c.transport == nil || !c.transport.FullComplete() {
		return errQuery
	}
	if err = c.close(); err != nil {
		return err
	}
	return o.emit(map[string]any{"kind": "closed"})
}
