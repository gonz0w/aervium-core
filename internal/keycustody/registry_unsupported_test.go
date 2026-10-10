// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import "testing"

func TestUnsupportedIdentitySources(t *testing.T) {
	if h, e := OpenIdentitySources(); h != nil || e != ErrIdentitySourcesUnsupported {
		t.Fatal("unsupported sources opened")
	}
	for _, h := range []*IdentitySources{nil, {}} {
		if i, e := h.Inventory(); i != nil || e != ErrIdentitySourcesUnsupported {
			t.Fatal("unsupported inventory exposed")
		}
		if digest, e := h.HelperSHA256(); digest != [32]byte{} || e != ErrIdentitySourcesUnsupported {
			t.Fatal("unsupported digest exposed")
		}
		if h.Revalidate() != ErrIdentitySourcesUnsupported || h.Close() != ErrIdentitySourcesUnsupported {
			t.Fatal("unsupported lifetime accepted")
		}
	}
}
