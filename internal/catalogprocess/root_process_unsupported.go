// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "context"

func newNativeRootHelper(context.Context, *installedSources, string, string) (*rootProcess, error) {
	return nil, errInstalled
}

func newNativeFullRootHelper(context.Context, *installedSources, string, string) (*rootProcess, error) {
	return nil, errInstalled
}
