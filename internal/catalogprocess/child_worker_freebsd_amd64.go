// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"os/exec"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// Fixed private composition, without caller/provider/command overrides. No
// installed caller or native execution is admitted here: full FD inventory,
// entry tracing, exact build/profile review and qualification remain required.
func collectNativeChild(ctx context.Context, peer string) (catalogroles.Result, error) {
	p, e := newNativeChildCustody(ctx, "owner", peer)
	if e != nil {
		return catalogroles.Result{}, errInstalled
	}
	return p.collect(func(work context.Context) (*client, error) {
		h := defaults(func() (*exec.Cmd, error) { return childWorkerCommand(work, peer) })
		return startChildWorker(work, peer, p.state.guard, h)
	})
}
