// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestInstalledRoleProfilePairs(t *testing.T) {
	base := installedBase(t)["candidate"]
	frame := func(peer, profile string, contract int) []byte {
		m := installedTestMap(t, base)
		s := installedPath(m, "slice")
		s["profile"], s["role_slice_contract"] = profile, contract
		m["peer"] = peer
		// Recompute even for rejected inputs. A stale digest would mask a
		// reader that failed to enforce its version or contract.
		m["sha256"] = fmt.Sprintf("%x", sha256.Sum256(installedTestWire(t, s)))
		return installedTestWire(t, m)
	}
	const current = "pg18.6-initial-four-role-v1"
	first := frame("runtime", current, 1)
	second := frame("migrator", current, 1)
	if !bytes.Equal(first, base) {
		t.Fatal("review the installed role vector")
	}
	ctx, cancel := installedTestContext(t)
	pair, err := readInstalledCandidates(ctx, bytes.NewReader(bytes.Join([][]byte{first, second}, nil)))
	cancel()
	if err != nil || len(pair[0].Bytes) == 0 || !bytes.Equal(pair[0].Bytes, pair[1].Bytes) || pair[0].SHA256 != pair[1].SHA256 {
		t.Fatal("expected matching current role slices")
	}
	for _, tc := range []struct {
		name, profile string
		contract      int
	}{
		{"unadmitted-server", "pg18.7-initial-four-role-v1", 1},
		{"wrong-family", "pg18.6-fixture-scope-v1", 1},
		{"older-contract", current, 0},
		{"newer-contract", current, 2},
	} {
		left := frame("runtime", tc.profile, tc.contract)
		right := frame("migrator", tc.profile, tc.contract)
		for name, frames := range map[string][][]byte{
			"runtime":  {left, second},
			"migrator": {first, right},
			"both":     {left, right},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				ctx, cancel := installedTestContext(t)
				defer cancel()
				got, err := readInstalledCandidates(ctx, bytes.NewReader(bytes.Join(frames, nil)))
				if err != errInstalled {
					t.Fatal("unexpected role refusal")
				}
				for _, result := range got {
					if result.Bytes != nil || result.SHA256 != [sha256.Size]byte{} {
						t.Fatal("partial role result escaped")
					}
				}
			})
		}
	}
}
