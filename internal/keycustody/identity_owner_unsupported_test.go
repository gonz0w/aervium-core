// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"testing"
)

func TestIdentityOwnerUnsupported(t *testing.T) {
	c := fixtureOwnerConfig(t)
	for _, role := range []identityRole{identityWriter, identityMigrator} {
		called := false
		o, err := admitIdentityOwner(context.Background(), c, role, func(*identityOwnerState, string) { called = true })
		if o != nil || err != errIdentityOwner || called {
			t.Fatal("unsupported platform admitted native construction")
		}
	}
}
