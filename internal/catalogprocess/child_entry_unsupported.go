// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "context"

func captureNativeChild(context.Context) (childEntryObservation, error) {
	return childEntryObservation{}, errInstalled
}
