// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import "testing"

func TestObserverSocketNativeUnsupportedRefuses(t *testing.T) {
	ctx, _ := packetContextTest(t)
	if p, e := newNativeObserverSocket(ctx, installedTarget{}); p != nil || e == nil {
		t.Fatal("unsupported native socket")
	}
}
