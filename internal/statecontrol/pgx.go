// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Only the already-owned child connection is used. This adapter never dials,
// closes, replaces, reconciles or borrows the guard connection. Child ownership
// of framing/transport/deadlines/Close/CleanupDone/Wait remains a mandatory gate.
type pgxSession struct{ conn *pgx.Conn }

func (p *pgxSession) closed() bool {
	return p == nil || p.conn == nil || p.conn.PgConn() == nil || p.conn.IsClosed()
}
func (p *pgxSession) status() byte {
	if p.closed() {
		return 0
	}
	return p.conn.PgConn().TxStatus()
}
func (p *pgxSession) exec(ctx context.Context, sql string, args ...any) (string, error) {
	if p.closed() || !live(ctx) {
		return "", ErrRejected
	}
	bound := append([]any{pgx.QueryExecModeSimpleProtocol}, args...)
	tag, err := p.conn.Exec(ctx, sql, bound...)
	return tag.String(), err // Caller distinguishes positive commit then expiry.
}
func (p *pgxSession) query(ctx context.Context, q querySpec, args ...any) ([][][]byte, error) {
	if p.closed() || !live(ctx) {
		return nil, ErrRejected
	}
	bound := append([]any{pgx.QueryExecModeSimpleProtocol}, args...)
	rows, err := p.conn.Query(ctx, q.sql, bound...)
	if rows == nil {
		return nil, ErrRejected
	}
	defer rows.Close()
	if err != nil || !fieldDescriptions(rows.FieldDescriptions(), q) {
		return nil, ErrRejected
	}
	var result [][][]byte
	for rows.Next() {
		if !live(ctx) || len(result) >= q.max {
			return nil, ErrRejected
		}
		raw := rows.RawValues()
		if len(raw) != len(q.columns) {
			return nil, ErrRejected
		}
		row := make([][]byte, len(raw))
		for i, b := range raw {
			if b == nil && !columnNullable(q, i) || len(b) > q.columns[i].width {
				return nil, ErrRejected
			}
			row[i] = bytes.Clone(b)
		}
		result = append(result, row)
	}
	if rows.Err() != nil || rows.CommandTag().String() != "SELECT "+strconv.Itoa(len(result)) || !live(ctx) {
		return nil, ErrRejected
	}
	return result, nil
}

func fieldDescriptions(fields []pgconn.FieldDescription, q querySpec) bool {
	if len(fields) != len(q.columns) || len(fields) > 17 {
		return false
	}
	for i, f := range fields {
		want := q.columns[i]
		if f.Name != want.name || f.DataTypeOID != want.oid || f.Format != pgx.TextFormatCode {
			return false
		}
	}
	return true
}
