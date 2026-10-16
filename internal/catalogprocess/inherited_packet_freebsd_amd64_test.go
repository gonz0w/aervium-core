// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"testing"
	"time"
)

// Compile-only until an exact child descriptor/native harness is admitted.
// Invalid contexts must refuse before touching the fixed inherited descriptor.
func TestInheritedNativeInvalidContextBeforeFD(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	long, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	for _, ctx := range []context.Context{nil, context.Background(), canceled, long} {
		p, e := adoptNativeInheritedPacket(ctx)
		if p != nil || e == nil {
			t.Fatal("invalid context adopted fd3")
		}
	}
}
