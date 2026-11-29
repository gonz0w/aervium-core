// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"context"
	"strconv"
	"time"
)

func (c *Control) currentDependency(ctx context.Context) context.Context {
	if c.streaming && c.dependencyCtx != nil {
		return c.dependencyCtx
	}
	return ctx
}
func (c *Control) dependencyLive(ctx context.Context) bool {
	return live(ctx) && live(c.currentDependency(ctx))
}
func (c *Control) nextDependency(ctx context.Context) (context.Context, error) {
	if !c.dependencyLive(ctx) {
		return nil, ErrRejected
	}
	if !c.streaming {
		return ctx, nil
	}
	if c.dependencyCancel != nil {
		c.dependencyCancel()
	}
	d := time.Now().Add(5 * time.Second)
	if c.runtimeRead != nil && c.runtimeRead.deadline.Before(d) {
		d = c.runtimeRead.deadline
	}
	if c.currentCeiling().Before(d) {
		d = c.currentCeiling()
	}
	if parent, ok := ctx.Deadline(); ok && parent.Before(d) {
		d = parent
	}
	c.dependencyCtx, c.dependencyCancel = context.WithDeadline(ctx, d)
	if !live(c.dependencyCtx) {
		return nil, ErrRejected
	}
	return c.dependencyCtx, nil
}
func (c *Control) exec(ctx context.Context, sql string, args ...any) (string, error) {
	work, err := c.nextDependency(ctx)
	if err != nil {
		return "", err
	}
	if c.streaming && sql == "COMMIT" {
		if c.refreshTimeouts(work) != nil {
			return "", ErrRejected
		}
	}
	if sql == "COMMIT" {
		c.commitEntered = true
	}
	// Preserve a positive COMMIT tag even if context expires during the call;
	// executeMode classifies that as committed-but-unusable, never rollback.
	return c.session.exec(work, sql, args...)
}

// Fixed session settings refresh within the SAME dependency context; neither
// SET can renew a page/commit attempt or outlive the original action remainder.
func (c *Control) refreshTimeouts(work context.Context) error {
	if !live(work) {
		return ErrRejected
	}
	d, _ := work.Deadline()
	ms := time.Until(d) / time.Millisecond
	if ms < 1 || ms > 5000 {
		return ErrRejected
	}
	for _, name := range []string{"statement_timeout", "lock_timeout"} {
		tag, e := c.session.exec(work, "SET LOCAL "+name+" = '"+strconv.FormatInt(int64(ms), 10)+"ms'")
		if e != nil || tag != "SET" || c.session.closed() || c.session.status() != 'T' || !live(work) {
			return ErrRejected
		}
	}
	return nil
}
