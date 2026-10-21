// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package installerbinding

import "testing"

func TestAuthenticationAcquisitionUnsupportedHostHasNoFallback(t *testing.T) {
	f := acquisitionFixture(t)
	if h, err := f.p.holdAuthenticationSources(acquisitionContext(t), f.e); h != nil || err != ErrBinding {
		t.Fatal("unsupported fixed constructor acquired native authority")
	}
}
