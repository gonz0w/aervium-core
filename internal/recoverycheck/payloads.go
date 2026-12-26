// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"crypto/ecdsa"
	"crypto/subtle"

	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

// InspectRestorePayloads checks typed records and the observed active chain
// at the decision watermark. It cannot prove generation or delivery.
func (s *KeyStage) InspectRestorePayloads(o Observation, c Change, f FreshAuthority) (Image, error) {
	return s.inspect(o, c, &f, true)
}

// InspectRotationPayloads checks typed records and active endpoint trust.
// A prior image uses only the original committed keys and certificates.
func (s *KeyStage) InspectRotationPayloads(o Observation, c Change) (Image, error) {
	return s.inspect(o, c, nil, true)
}

// Called only after exact proposal, ring, ledger and readback checks. Open
// each credential against its own independently assembled record context.
// Never use a header to select a key or return the decoded values.
func (s *KeyStage) payloadsMatch(observed *snapshot, image Image, restore bool) bool {
	// matchesImage bound this watermark to the attempted decision even on
	// rollback. A successful restore may have retired an expired source CA.
	b := s.source.Control.Binding
	expected := durableendpoint.Binding{Environment: b.Environment, Account: string(b.Account[:])}
	active := observed.Endpoint
	if durableendpoint.CheckActiveMaterial(expected, active.Secrets, active.CA, active.Leaf,
		durableendpoint.UTC(observed.Control.Watermark), s.ring) != nil {
		return false
	}
	reset := image == ReplacementAuthority && restore
	var fresh string
	if reset {
		for id, k := range observed.keys {
			if _, retained := s.source.keys[id]; retained {
				continue
			}
			// credentialsMatch already required exactly one new bootstrap key.
			var err error
			fresh, err = s.ring.OpenSigning(k.Secret.Bytes, k.Secret.Context)
			if err != nil {
				return false
			}
		}
		if fresh == "" {
			return false
		}
	}
	for id, k := range s.source.keys {
		original, err := s.ring.OpenSigning(k.Secret.Bytes, k.Secret.Context)
		if err != nil {
			return false
		}
		if image == PriorAuthority {
			continue
		}
		if reset && subtle.ConstantTimeCompare([]byte(original), []byte(fresh)) == 1 {
			return false
		}
		next, ok := observed.keys[id]
		if !ok {
			// The metadata comparison permits only the expected retirements.
			if !reset || (k.Kind != session && k.OwnerID != s.source.Control.BootstrapID) {
				return false
			}
			continue
		}
		replacement, err := s.ring.OpenSigning(next.Secret.Bytes, next.Secret.Context)
		if err != nil || subtle.ConstantTimeCompare([]byte(original), []byte(replacement)) != 1 {
			return false
		}
	}
	if image == PriorAuthority {
		return true // CheckActiveMaterial already opened the original endpoint.
	}
	oldCA, oldLeaf, oldCursor, ok := openEndpoint(s.ring, s.source)
	if !ok {
		return false
	}
	ca, leaf, cursor, ok := openEndpoint(s.ring, observed)
	if !ok {
		return false
	}
	sameCursor := subtle.ConstantTimeCompare(oldCursor[:], cursor[:]) == 1
	if reset {
		return !sameCursor && !ca.Equal(leaf) && !ca.Equal(oldCA) && !ca.Equal(oldLeaf) && !leaf.Equal(oldCA) && !leaf.Equal(oldLeaf)
	}
	return sameCursor && ca.Equal(oldCA) && leaf.Equal(oldLeaf)
}

func openEndpoint(ring *secretformat.KeyRing, state *snapshot) (*ecdsa.PrivateKey, *ecdsa.PrivateKey, [32]byte, bool) {
	rows := state.Endpoint.Secrets
	contextFor := func(i int, purpose secretformat.Purpose) secretformat.Context {
		return secretformat.Context{
			Environment: state.Control.Binding.Environment, Account: string(state.Control.Binding.Account[:]),
			Record: rows[i].RecordID, WrappingKey: state.Control.ActiveKey.ID, Purpose: purpose,
		}
	}
	ca, err := ring.OpenTLS(rows[0].Envelope, contextFor(0, secretformat.TLSCA))
	if err != nil {
		return nil, nil, [32]byte{}, false
	}
	leaf, err := ring.OpenTLS(rows[1].Envelope, contextFor(1, secretformat.TLSLeaf))
	if err != nil {
		return nil, nil, [32]byte{}, false
	}
	cursor, err := ring.OpenPagination(rows[2].Envelope, contextFor(2, secretformat.PaginationHMAC))
	return ca, leaf, cursor, err == nil
}
