// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"testing"
)

// Unbounded input refuses before syscall/driver; no main/child is launched.
func TestFullEntryPureObserverRefusal(t *testing.T) {
	if _, e := collectNativeFullChildObserver(context.Background(), "runtime"); e == nil {
		t.Fatal("unbounded original")
	}
}
