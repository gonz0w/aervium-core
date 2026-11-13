// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

func newNativeFullChildCustody(context.Context, string, string) (*childCustody, error) {
	return nil, errInstalled
}
func collectNativeFullChild(context.Context, string) (catalogroles.Result, error) {
	return catalogroles.Result{}, errInstalled
}
