// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "context"

func newNativeChildCustody(context.Context, string, string) (*childCustody, error) {
	return nil, errInstalled
}
