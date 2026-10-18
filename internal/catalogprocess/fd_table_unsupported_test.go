// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import (
	"context"
	"testing"
	"time"
)

func TestFDTableNativeUnsupported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if v, e := captureNativeFDTable(ctx); e == nil || v != (fdTable{}) {
		t.Fatal("unsupported inventory fallback")
	}
}
