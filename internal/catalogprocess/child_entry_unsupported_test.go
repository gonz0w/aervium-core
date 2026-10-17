// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "testing"

func TestChildNativeUnsupportedNeverAdmits(t *testing.T) {
	ctx, _ := packetContextTest(t)
	if _, e := captureNativeChild(ctx); e == nil {
		t.Fatal("unsupported capture")
	}
	if p, e := newNativeChildCustody(ctx, "owner", "runtime"); p != nil || e == nil {
		t.Fatal("unsupported child custody")
	}
	if r, e := collectNativeChild(ctx, "runtime"); e == nil || len(r.Bytes) != 0 || r.SHA256 != [32]byte{} {
		t.Fatal("unsupported collection")
	}
}
