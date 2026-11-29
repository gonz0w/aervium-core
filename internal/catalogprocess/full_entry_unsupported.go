//go:build !freebsd || !amd64

// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"os"
)

func prepareFullEntryPipes(context.Context) (*os.File, *os.File, error) {
	return nil, nil, errInstalled
}
