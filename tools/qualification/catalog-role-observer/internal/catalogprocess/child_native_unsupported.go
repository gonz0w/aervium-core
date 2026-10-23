// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "context"

func collectNativeChildObserver(context.Context, string) (childObserverResult, error) {
	return childObserverResult{}, errInstalled
}

func collectNativeFullChildObserver(context.Context, string) (childObserverResult, error) {
	return childObserverResult{}, errInstalled
}
