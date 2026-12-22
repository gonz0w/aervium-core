// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

const maxLifetimes = 4096
const maxAttempts = 1 << 24

// Lifetime joins one wrapping-key catalog entry to its attempt ledger.
type Lifetime struct {
	Binding  statecontrol.Binding
	Key      statecontrol.KeyLifetime
	Attempts uint32
}

// KeySet combines the retained local ring with the entire supplied catalog,
// including retired entries whose material may no longer be in that ring.
type KeySet struct {
	Ring    *secretformat.KeyRing
	History []Lifetime
}

// KeyStage keeps the source snapshot and planned registration together.
// It grants no authority to install, seal, commit or retry an operation.
type KeyStage struct {
	source       *snapshot
	ring         *secretformat.KeyRing
	history      map[uint16]Lifetime
	registration Lifetime
}

func (Lifetime) String() string     { return "[wrapping lifetime redacted]" }
func (v Lifetime) GoString() string { return v.String() }
func (KeySet) String() string       { return "[recovery keys redacted]" }
func (v KeySet) GoString() string   { return v.String() }
func (KeyStage) String() string     { return "[key stage redacted]" }
func (v KeyStage) GoString() string { return v.String() }

// StageKeys plans one new slot from an unordered, complete source history.
// backups lists the distinct IDs required by independently retained backups.
// The caller must separately establish the origin and freshness of addition.
func StageKeys(source *statecontrol.StateIterator, current KeySet, addition *secretformat.KeyRing, backups []secretformat.ID) (*KeyStage, error) {
	old, err := read(source)
	if err != nil || len(current.History) != int(old.Control.WrappingLifetimes) || len(current.History) >= maxLifetimes ||
		!statecontrol.AuditCapacity(old.Audit, 2) {
		return nil, statecontrol.ErrRejected
	}

	history := make(map[uint16]Lifetime, len(current.History))
	ids := make(map[[16]byte]bool, len(current.History))
	for _, v := range current.History {
		if v.Binding != old.Control.Binding || v.Key.Slot == 0 || v.Key.Slot > maxLifetimes || v.Key.ID == ([16]byte{}) ||
			ids[v.Key.ID] || v.Attempts > maxAttempts {
			return nil, statecontrol.ErrRejected
		}
		if _, ok := history[v.Key.Slot]; ok {
			return nil, statecontrol.ErrRejected
		}
		ids[v.Key.ID] = true
		history[v.Key.Slot] = v
	}
	active := old.Control.ActiveKey
	if v := history[active.Slot]; v.Key != active || v.Attempts != old.Control.Attempts {
		return nil, statecontrol.ErrRejected
	}

	ring, id, err := current.Ring.Stage(addition, active.ID, backups)
	if err != nil || ids[id] {
		return nil, statecontrol.ErrRejected
	}
	// Registration starts at zero. Never infer a free slot from the row count.
	for slot := uint16(1); slot <= maxLifetimes; slot++ {
		if _, occupied := history[slot]; !occupied {
			registration := Lifetime{Binding: old.Control.Binding, Key: statecontrol.KeyLifetime{ID: id, Slot: slot}}
			return &KeyStage{source: old, ring: ring, history: history, registration: registration}, nil
		}
	}
	return nil, statecontrol.ErrRejected
}

// Prepare returns private canonical file bytes and the proposed zero-attempt
// registration. The caller owns the bytes and must keep them out of diagnostics.
func (s *KeyStage) Prepare() ([]byte, Lifetime, error) {
	if s == nil || s.source == nil {
		return nil, Lifetime{}, statecontrol.ErrRejected
	}
	data, err := s.ring.Encode()
	if err != nil {
		return nil, Lifetime{}, statecontrol.ErrRejected
	}
	return data, s.registration, nil
}

// CheckRegistration checks the proposed ring and complete history immediately
// after registration, before any reservations. It cannot confirm a commit.
func (s *KeyStage) CheckRegistration(observed KeySet) error {
	return s.checkReadback(observed, 0)
}

// BuildRotation checks the ring and ledger after the supplied reservations
// against the original stage before building a detached rotation candidate.
func (s *KeyStage) BuildRotation(observed KeySet, c Change) (*Candidate, error) {
	return s.build(observed, c, nil)
}

// BuildRestore applies the same readback checks before resetting authority.
func (s *KeyStage) BuildRestore(observed KeySet, c Change, f FreshAuthority) (*Candidate, error) {
	return s.build(observed, c, &f)
}

func (s *KeyStage) build(observed KeySet, c Change, f *FreshAuthority) (*Candidate, error) {
	if s == nil || c.Key != s.registration.Key || s.checkReadback(observed, c.Attempts) != nil {
		return nil, statecontrol.ErrRejected
	}
	return buildSnapshot(s.source, c, f)
}

func (s *KeyStage) checkReadback(observed KeySet, attempts uint32) error {
	if s == nil || s.source == nil || attempts > maxAttempts ||
		len(observed.History) != len(s.history)+1 || !s.ring.Matches(observed.Ring) {
		return statecontrol.ErrRejected
	}
	// Every old ledger must match exactly. Only the newly registered version
	// may have consumed reservations, including failed attempts.
	fresh := s.registration
	fresh.Attempts = attempts
	var seen [maxLifetimes + 1]bool
	for _, row := range observed.History {
		slot := row.Key.Slot
		if slot == 0 || slot > maxLifetimes || seen[slot] {
			return statecontrol.ErrRejected
		}
		seen[slot] = true
		if slot == fresh.Key.Slot {
			if row != fresh {
				return statecontrol.ErrRejected
			}
		} else if old, ok := s.history[slot]; !ok || row != old {
			return statecontrol.ErrRejected
		}
	}
	return nil
}
