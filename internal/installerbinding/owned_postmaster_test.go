// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"context"
	"testing"
)

func TestOwnedPostmasterPureGroups(t *testing.T) {
	v := nativeProcessIdentity{groups: [16]uint32{203, 302}, count: 2}
	if !ownedPostmasterGroups(v, []uint32{302, 203}) {
		t.Fatal("captured exact groups")
	}
	for _, g := range [][]uint32{nil, {203}, {203, 303}, {203, 203}, {0, 203}, {203, 302, 400}} {
		if ownedPostmasterGroups(v, g) {
			t.Fatal("substituted group set")
		}
	}
	v.groups[1] = 203
	if ownedPostmasterGroups(v, []uint32{203, 203}) {
		t.Fatal("duplicate kernel groups")
	}
	if _, e := ObserveOwnedPostmaster(context.Background(), nil, 203, 203, []uint32{203}); e != ErrBinding {
		t.Fatal("missing original before native observation")
	}
}
