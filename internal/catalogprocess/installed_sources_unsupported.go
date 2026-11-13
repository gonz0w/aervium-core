// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "context"

// No pathname/host/CGO fallback or portable source metadata becomes authority.
func newNativeInstalledSources(context.Context, string, string) (*installedSources, error) {
	return nil, errInstalled
}

func newNativeFullInstalledSources(context.Context, string, string) (*installedSources, error) {
	return nil, errInstalled
}
