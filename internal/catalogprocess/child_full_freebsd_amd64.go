// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"os/exec"
)

// A source-only fixed FULL composition; not a qualified native entry. It keeps
// the original kernel parent, descriptors, root packets and observer joins.
func newNativeFullChildCustody(ctx context.Context, kind, peer string) (*childCustody, error) {
	return newChildCustodyProfile(ctx, kind, peer, childCustodyOps{capture: captureNativeFullChild, packet: adoptNativeInheritedPacket, sources: func(work context.Context) (*childSources, error) {
		return newChildSourcesProfile(work, openNativeInstalledSource, true)
	}}, true)
}
func collectNativeFullChild(ctx context.Context, peer string) (catalogroles.Result, error) {
	p, e := newNativeFullChildCustody(ctx, "owner", peer)
	if e != nil {
		return catalogroles.Result{}, errInstalled
	}
	return p.collect(func(work context.Context) (*client, error) {
		h := defaults(func() (*exec.Cmd, error) { return childWorkerProfileCommand(work, peer, true) })
		return startChildWorkerProfile(work, peer, p.state.guard, h, true)
	})
}
