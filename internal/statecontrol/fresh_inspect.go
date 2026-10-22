// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import "context"

// InspectFresh is the fixed original installer's pre-key empty-state check.
// It changes no row, allocates no key, and grants no native/write permission.
// The parent and original worker must retain their own locks and bind this
// exact acknowledged operation before key publication and registration.
func (c *Control) InspectFresh() (Outcome, error) {
	if c == nil || c.controlState == nil || !c.installer {
		return Outcome{}, ErrRejected
	}
	return c.execute(func(ctx context.Context) error {
		if c.manifest(ctx) != nil {
			return ErrRejected
		}
		rows, e := c.read(ctx, qEmpty, 'T')
		if e != nil || len(rows) != 1 || len(rows[0]) != 17 {
			return ErrRejected
		}
		for _, value := range rows[0] {
			if string(value) != "f" {
				return ErrRejected
			}
		}
		return nil
	})
}
