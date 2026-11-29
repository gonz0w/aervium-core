// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"testing"
)

// Compile-only on held native hosts. Invalid original context and absent held
// sources refuse before credentials, descriptors, packet pairs or Start.
func TestFullInstalledPureNativeRootRefusesMissingAuthority(t *testing.T) {
	if p, e := newNativeFullRootHelper(context.Background(), nil, "owner", "runtime"); p != nil || e != errInstalled {
		t.Fatal("missing original authority admitted")
	}
}
