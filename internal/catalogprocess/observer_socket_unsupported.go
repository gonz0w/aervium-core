// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "context"

func newNativeObserverSocket(context.Context, installedTarget) (*observerSocket, error) {
	return nil, errInstalled
}
