// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package catalogprocess

import (
	"context"
	"testing"
)

func TestInstalledSourcesNoUnsupportedNativeFallback(t *testing.T) {
	if s, e := newNativeInstalledSources(context.Background(), "", ""); s != nil || e != errInstalled {
		t.Fatal("unsupported host gained native file authority")
	}
}
