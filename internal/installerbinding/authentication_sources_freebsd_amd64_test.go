// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package installerbinding

import (
	"context"
	"syscall"
	"testing"
)

// Cross-compiled only in this source delivery. Invalid inputs reject before
// platform lookup or any source open; this is not a native fixture experiment.
func TestAuthenticationNativeEntryRejectsInvalidInputs(t *testing.T) {
	f := acquisitionFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{nil, ctx, context.Background()} {
		if h, err := f.p.holdAuthenticationSources(c, f.e); h != nil || err != ErrBinding {
			t.Fatal("invalid native context admitted")
		}
	}
	for _, p := range []*Plan{nil, {}} {
		if h, err := p.holdAuthenticationSources(context.Background(), f.e); h != nil || err != ErrBinding {
			t.Fatal("invalid native plan admitted")
		}
	}
	if h, err := f.p.holdAuthenticationSources(context.Background(), Provenance{}); h != nil || err != ErrBinding {
		t.Fatal("missing expected provenance admitted")
	}
}

func TestAuthenticationNativeNodeDoesNotTruncateLinks(t *testing.T) {
	if authenticationNode(syscall.Stat_t{Nlink: 4294967296}, Directory) != (Node{}) {
		t.Fatal("native link count truncated")
	}
	if authenticationNode(syscall.Stat_t{Nlink: 4294967295}, Directory).Links != 4294967295 {
		t.Fatal("representable link count refused")
	}
}
