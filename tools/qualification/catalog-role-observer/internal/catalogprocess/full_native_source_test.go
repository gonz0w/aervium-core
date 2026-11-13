// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"testing"
)

// No positive context: fixed entry refuses before native observation or driver.
func TestFullQualificationPureObserverEntry(t *testing.T) {
	if _, e := collectNativeFullChildObserver(context.Background(), "runtime"); e == nil {
		t.Fatal("unbounded native entry")
	}
}
