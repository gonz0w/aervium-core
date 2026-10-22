// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// DiscoverWriterBinding reads the database-authoritative immutable environment
// when the held config supplies only account ID. It never treats request/key-file
// metadata as an expected environment and returns detached metadata only. The
// same verified writer auxiliary connection must remain owned for LoadState.
func DiscoverWriterBinding(ctx context.Context, conn *pgx.Conn, account [12]byte) (Binding, Outcome, error) {
	return discoverWriterBinding(ctx, &pgxSession{conn: conn}, account)
}
func discoverWriterBinding(ctx context.Context, s session, account [12]byte) (Binding, Outcome, error) {
	c := &Control{controlState: &controlState{ctx: ctx, session: s, binding: Binding{Account: account}}}
	if ctx != nil {
		c.deadline, _ = ctx.Deadline()
	}
	c.failed = s == nil || !live(ctx) || time.Until(c.deadline) > 60*time.Second
	for _, v := range account {
		if v < '0' || v > '9' {
			c.failed = true
		}
	}
	var result Binding
	out, e := c.execute(func(work context.Context) error {
		rows, e := c.read(work, qAnchor, 'T')
		if e != nil || len(rows) != 1 || !bytes.Equal(rows[0][1], byteaText(account[:])) || string(rows[0][2]) != "1" {
			return ErrRejected
		}
		env, ok := id16(rows[0][0])
		if !ok {
			return ErrRejected
		}
		c.binding.Environment = env
		if c.manifest(work) != nil {
			return ErrRejected
		}
		result = c.binding
		return nil
	})
	if e != nil {
		return Binding{}, out, e
	}
	return result, out, nil
}
