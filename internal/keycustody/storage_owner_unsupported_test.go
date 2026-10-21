// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"testing"
)

func TestStoragePrefixUnsupportedBeforeAcquisition(t *testing.T) {
	called := false
	if o, err := admitOwnedControl(context.Background(), "/no-lookup/config-v1.json", identityWriter, true, func(*identityOwnerState, string) { called = true }); o != nil || err != errIdentityOwner || called {
		t.Fatal("unsupported host reached storage acquisition")
	}
	h := newHeldStorageSources()
	if h.open(nil) != ErrUnsupported || h.acquireEnvironmentLock() != ErrUnsupported || h.revalidate() != ErrUnsupported || h.close() != nil {
		t.Fatal("unsupported holder admitted storage")
	}
}
