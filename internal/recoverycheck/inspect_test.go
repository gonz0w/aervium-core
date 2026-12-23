// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"fmt"
	"slices"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func TestRecoveryInterrupted(t *testing.T) {
	for _, reset := range []bool{false, true} {
		name := "rotation"
		if reset {
			name = "restore"
		}
		t.Run(name, func(t *testing.T) {
			old, _, _ := stagingFixture(t)
			stage, set := planFixture(t, old)
			c, f := replacements(reset)
			set.History[3].Attempts = c.Attempts
			var fresh *FreshAuthority
			if reset {
				fresh = &f
			}
			proposal, err := stage.build(set, c, fresh)
			if err != nil {
				t.Fatal(err)
			}
			inspect := func(o Observation, want Image) {
				t.Helper()
				var got Image
				var err error
				if reset {
					got, err = stage.InspectRestore(o, c, f)
				} else {
					got, err = stage.InspectRotation(o, c)
				}
				if got != want || want == Unresolved && err != statecontrol.ErrRejected || want != Unresolved && err != nil {
					t.Fatalf("image %d, want %d, error %v", got, want, err)
				}
			}
			prior := old
			prior.Control.WrappingLifetimes++
			prior.Control.Watermark = c.Decision
			next := proposal.State
			slices.Reverse(next.Principals)
			slices.Reverse(next.Credentials)
			pair := proposal.Pair[:]
			inspect(Observation{set, prior.Iterator(), nil}, PriorAuthority)
			inspect(Observation{set, next.Iterator(), pair}, ReplacementAuthority)
			inspect(Observation{set, old.Iterator(), nil}, Unresolved)
			inspect(Observation{set, prior.Iterator(), pair}, Unresolved)
			inspect(Observation{set, next.Iterator(), nil}, Unresolved)
			inspect(Observation{set, next.Iterator(), pair[:1]}, Unresolved)
			inspect(Observation{set, next.Iterator(), []durableaudit.EventRow{pair[1], pair[0]}}, Unresolved)
			altered := proposal.Pair
			altered[1].Canonical = slices.Clone(pair[1].Canonical)
			altered[1].Canonical[1] ^= 1
			inspect(Observation{set, next.Iterator(), altered[:]}, Unresolved)
			lost := KeySet{set.Ring, slices.Clone(set.History)}
			lost.History[3].Attempts--
			inspect(Observation{lost, prior.Iterator(), nil}, Unresolved)
			inspect(Observation{lost, next.Iterator(), pair}, Unresolved)
			bad := prior
			bad.Control.Watermark = old.Control.Watermark
			inspect(Observation{set, bad.Iterator(), nil}, Unresolved)
			bad = next
			bad.Endpoint.Secrets[0] = old.Endpoint.Secrets[0]
			inspect(Observation{set, bad.Iterator(), pair}, Unresolved)
			bad = next
			bad.Audit.PendingBytes++
			inspect(Observation{set, bad.Iterator(), pair}, Unresolved)
			// Keep valid headers while changing the actual stored ciphertext.
			next.Credentials[0].Secret.Bytes[90] ^= 1
			inspect(Observation{set, next.Iterator(), pair}, Unresolved)
			prior.Endpoint.Secrets[2].Envelope[90] ^= 1
			inspect(Observation{set, prior.Iterator(), nil}, Unresolved)
			if fmt.Sprintf("%#v", Observation{set, nil, pair}) != "[recovery observation redacted]" {
				t.Fatal("unredacted observation")
			}
		})
	}
}
