// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import (
	"context"
	"testing"
)

// Unsupported hosts never substitute a fake/native launcher or inspect sources.
func TestFullInstalledPureUnsupportedRoot(t *testing.T) {
	if p, e := newNativeFullRootHelper(context.Background(), nil, "owner", "runtime"); p != nil || e != errInstalled {
		t.Fatal("unsupported root route supplied")
	}
}
