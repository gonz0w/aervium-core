// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"net"

	"github.com/gonz0w/aervium-core/internal/roleobserver"
)

// Isolated qualification module only. Fix the admitted driver internally while
// retaining the explicitly synthetic host dial seam. No native socket/profile,
// installed entrypoint, operator input or main-module driver dependency exists.
func observeChildPGX(p *childCustody, dial func(context.Context) (net.Conn, error)) (childObserverResult, error) {
	return p.observeDriver(childObserverOps{dial: dial, driver: roleobserver.Observe})
}
