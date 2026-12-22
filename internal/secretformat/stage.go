// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"crypto/subtle"
	"maps"
)

// Stage combines a retained ring and one separately parsed addition. The
// source active ID and every distinct backup requirement must already be
// available before the addition. No entry is retired or made active here.
// A parsed addition cannot prove generation, provenance or ledger freshness.
func (r *KeyRing) Stage(addition *KeyRing, active ID, backups []ID) (*KeyRing, ID, error) {
	if r == nil || len(r.keys) == 0 || len(r.keys) >= maxKeys || addition == nil || len(addition.keys) != 1 || len(backups) > maxKeys {
		return nil, ID{}, ErrKeyRing
	}
	if _, ok := r.keys[active]; !ok {
		return nil, ID{}, ErrKeyRing
	}
	for _, id := range backups {
		if _, ok := r.keys[id]; !ok {
			return nil, ID{}, ErrKeyRing
		}
	}
	for id, material := range addition.keys {
		if _, exists := r.keys[id]; exists || material == ([32]byte{}) {
			return nil, ID{}, ErrKeyRing
		}
		for _, old := range r.keys {
			if subtle.ConstantTimeCompare(material[:], old[:]) == 1 {
				return nil, ID{}, ErrKeyRing
			}
		}
		staged := &KeyRing{keys: maps.Clone(r.keys)}
		staged.keys[id] = material
		return staged, id, nil
	}
	return nil, ID{}, ErrKeyRing
}

// Matches compares every parsed ID and its material regardless of file order.
// Neither private bytes nor key fingerprints are returned.
func (r *KeyRing) Matches(other *KeyRing) bool {
	if r == nil || other == nil || len(r.keys) == 0 || len(r.keys) != len(other.keys) {
		return false
	}
	same := 1
	for id, want := range r.keys {
		got, ok := other.keys[id]
		if !ok {
			return false
		}
		same &= subtle.ConstantTimeCompare(want[:], got[:])
	}
	return same == 1
}
