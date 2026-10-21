// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"testing"
)

func TestControlOwnerUnsupportedBeforeSourceAcquisition(t *testing.T) {
	for _, role := range []identityRole{identityWriter, identityMigrator} {
		called := false
		if o, err := admitControlOwner(context.Background(), "/no-lookup/config-v1.json", role, func(*identityOwnerState, string) { called = true }); o != nil || err != errIdentityOwner || called {
			t.Fatal("unsupported host reached native custody")
		}
	}
}
