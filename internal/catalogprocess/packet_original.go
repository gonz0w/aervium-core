// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

// Record the actual close callback once BEFORE invocation. An uncertain close
// is not retried, even after late nil or during route teardown; the retaining
// native pair remains responsible for its object/reference and uncertainty.
// This scheduling record alone provides no native descriptor/closure proof.
type packetOriginalClose struct {
	attempted bool
	err       error
}

func (c *packetOriginalClose) run(close func() error) error {
	if c.attempted {
		return c.err
	}
	c.attempted = true
	if close == nil || close() != nil {
		c.err = errCleanup
	}
	return c.err
}
