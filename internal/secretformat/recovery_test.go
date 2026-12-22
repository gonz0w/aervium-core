// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"bytes"
	"testing"
)

// All material is synthetic. The expected key comes from the snapshot's
// active ID, never from an individual envelope or the order of the ring.
func TestRecoveryRetainedAndRotatedSets(t *testing.T) {
	retained := mustRing(t)
	oldKey := fixtureContext().WrappingKey
	newKey := ID(pattern(64, 16))
	purposes := [...]Purpose{IAMSigning, STSSigning, TLSCA, TLSLeaf, PaginationHMAC}
	type snapshot [len(purposes)][]byte
	var backup, rotated snapshot
	var contexts [len(purposes)]Context
	var bodies [len(purposes)][]byte

	oldCipher := fixtureAEAD(t, true, 0)
	newCipher := fixtureAEAD(t, true, 32)
	for i, p := range purposes {
		c := fixtureContext()
		c.Record[0] += byte(i)
		c.Purpose = p
		contexts[i] = c
		bodies[i] = payloadFixtureBody(t, p)
		frame := payloadFrame(p, bodies[i])
		header, aad := payloadFixtureHeader(len(frame), c)
		backup[i] = append(header, oldCipher.Seal(nil, nil, frame, aad)...)

		// Rewrap the authenticated bytes, keeping the original record binding.
		plain, err := retained.Open(backup[i], c)
		if err != nil || !bytes.Equal(plain, frame) {
			t.Fatal("source record unavailable", p)
		}
		c.WrappingKey = newKey
		header, aad = payloadFixtureHeader(len(plain), c)
		rotated[i] = append(header, newCipher.Seal(nil, nil, plain, aad)...)

		other := c
		other.Record[1] ^= 1
		requireTypedRejection(t, retained, rotated[i], other)
	}

	readable := func(ring *KeyRing, rows snapshot, active ID) bool {
		t.Helper()
		for i, c := range contexts {
			c.WrappingKey = active
			body, err := typedResult(t, ring, rows[i], c)
			if err != nil || !bytes.Equal(body, bodies[i]) {
				return false
			}
		}
		return true
	}

	// A staged ring can read either complete commit. No single active ID
	// can authorize a torn set, even if both keys are present.
	const allNew = 1<<len(purposes) - 1
	for mask := 0; mask <= allNew; mask++ {
		rows := backup
		for i := range rows {
			if mask&(1<<i) != 0 {
				rows[i] = rotated[i]
			}
		}
		if readable(retained, rows, oldKey) != (mask == 0) ||
			readable(retained, rows, newKey) != (mask == allNew) {
			t.Fatalf("unexpected active key for replacement mask %05b", mask)
		}
	}

	for _, tc := range []struct {
		name         string
		ring         string
		oldOK, newOK bool
	}{
		{"before staging", fixtureRing(fixtureEntry(48, 0)), true, false},
		{"lost backup key", fixtureRing(fixtureEntry(64, 32)), false, true},
		{"wrong old material", fixtureRing(fixtureEntry(48, 1), fixtureEntry(64, 32)), false, true},
		{"wrong new material", fixtureRing(fixtureEntry(48, 0), fixtureEntry(64, 33)), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, err := ParseKeyRing([]byte(tc.ring))
			if err != nil {
				t.Fatal("invalid ring fixture")
			}
			if readable(ring, rotated, newKey) != tc.newOK || readable(ring, backup, oldKey) != tc.oldOK {
				t.Fatal("unexpected live or retained backup readability")
			}
		})
	}
}
