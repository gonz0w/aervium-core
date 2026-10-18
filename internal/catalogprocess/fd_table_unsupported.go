// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "context"

func captureNativeFDTable(context.Context) (fdTable, error) { return fdTable{}, errInstalled }
