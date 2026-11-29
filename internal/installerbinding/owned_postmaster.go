// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"context"
	"os"
	"slices"
)

// ObserveOwnedPostmaster reuses the existing fixed FreeBSD process observation.
// The caller must retain its original Start/Wait handle; a supplied Process is
// not proof of ownership and this function never signals, waits or reconstructs
// one. Only the original handle's PID is observed; no enumeration or retry.
func ObserveOwnedPostmaster(ctx context.Context, original *os.Process, uid, gid uint32, groups []uint32) (Process, error) {
	if !nativeContextLive(ctx) || original == nil || original.Pid < 1 || original.Pid > 2147483647 {
		return Process{}, ErrBinding
	}
	observe := fixedNativeSourceOps().process
	if observe == nil {
		return Process{}, ErrBinding
	}
	v, e := observe(ctx, uint32(original.Pid), uid, gid)
	if e != nil || !nativeContextLive(ctx) || !ownedPostmasterGroups(v, groups) {
		return Process{}, ErrBinding
	}
	return v.process, nil
}
func ownedPostmasterGroups(v nativeProcessIdentity, want []uint32) bool {
	if len(want) < 1 || len(want) > 3 || int(v.count) != len(want) {
		return false
	}
	actual := slices.Clone(v.groups[:v.count])
	expected := slices.Clone(want)
	slices.Sort(actual)
	slices.Sort(expected)
	for i, g := range actual {
		if g == 0 || i > 0 && actual[i-1] == g || expected[i] != g {
			return false
		}
	}
	return true
}
