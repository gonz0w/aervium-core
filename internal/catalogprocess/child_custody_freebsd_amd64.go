// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import "context"

// Concrete read-only child component only: no installed caller, FD-inventory
// qualification, database opening or native dispatch. Before execution, exact
// source/build/binary/entry/FD profile and measurement review remain mandatory.
func newNativeChildCustody(ctx context.Context, kind, peer string) (*childCustody, error) {
	return newChildCustody(ctx, kind, peer, childCustodyOps{capture: captureNativeChild, packet: adoptNativeInheritedPacket, sources: func(work context.Context) (*childSources, error) {
		return newChildSources(work, openNativeInstalledSource)
	}})
}
