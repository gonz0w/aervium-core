// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"testing"
)

// Compile-only: no valid-context child/native execution is admitted here.
func TestChildNativeRejectsBeforeKernelAndFDCalls(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if _, e := captureNativeChild(ctx); e == nil {
			t.Fatal("invalid context captured kernel")
		}
		if p, e := newNativeChildCustody(ctx, "owner", "runtime"); p != nil || e == nil {
			t.Fatal("invalid context adopted fd3")
		}
		if r, e := collectNativeChild(ctx, "runtime"); e == nil || len(r.Bytes) != 0 || r.SHA256 != [32]byte{} {
			t.Fatal("invalid collection reached fd3")
		}
	}
	if _, e := childKernelPath(0); e == nil {
		t.Fatal("invalid PID reached syscall")
	}
}
