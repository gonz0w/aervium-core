// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "testing"

func TestInheritedUnsupportedNeverAdopts(t *testing.T) {
	ctx, _ := packetContextTest(t)
	if p, e := adoptNativeInheritedPacket(ctx); p != nil || e == nil {
		t.Fatal("unsupported platform adopted fd3")
	}
}
