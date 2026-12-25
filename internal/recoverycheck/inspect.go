// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"reflect"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Image describes an observed match, never a commit acknowledgement or permission
// to retry, start a listener or deliver a credential.
type Image uint8

const (
	Unresolved Image = iota
	PriorAuthority
	ReplacementAuthority
)

// Observation is a single detached readback after an uncertain outer commit.
// Suffix must contain all rows after the source's last audit sequence.
type Observation struct {
	Keys   KeySet
	State  *statecontrol.StateIterator
	Suffix []durableaudit.EventRow
}

func (Observation) String() string     { return "[recovery observation redacted]" }
func (o Observation) GoString() string { return o.String() }

// InspectRestore compares a stopped target with the attempted authority reset.
func (s *KeyStage) InspectRestore(o Observation, c Change, f FreshAuthority) (Image, error) {
	return s.inspect(o, c, &f, false)
}

// InspectRotation compares a stopped target with the attempted rewrap.
func (s *KeyStage) InspectRotation(o Observation, c Change) (Image, error) {
	return s.inspect(o, c, nil, false)
}

func (s *KeyStage) inspect(o Observation, c Change, f *FreshAuthority, verifyPayloads bool) (Image, error) {
	if len(o.Suffix) != 0 && len(o.Suffix) != 2 {
		return Unresolved, statecontrol.ErrRejected
	}
	// Reconstruct from the original proposal and check the retained ring and
	// complete ledgers even when the old active version is still visible.
	proposed, err := s.build(o.Keys, c, f)
	if err != nil {
		return Unresolved, statecontrol.ErrRejected
	}
	observed, err := read(o.State)
	if err != nil {
		return Unresolved, statecontrol.ErrRejected
	}

	expected := proposed.State
	match := ReplacementAuthority
	if len(o.Suffix) == 0 {
		// Independent registration and time commits survive an outer rollback.
		// The old active ID still selects its original attempt counter.
		expected = s.source.HydratedState
		expected.Control.WrappingLifetimes = proposed.State.Control.WrappingLifetimes
		expected.Control.Watermark = c.Decision
		match = PriorAuthority
	} else if !reflect.DeepEqual(o.Suffix, proposed.Pair[:]) {
		return Unresolved, statecontrol.ErrRejected
	}
	if !matchesImage(observed, expected) {
		return Unresolved, statecontrol.ErrRejected
	}
	if verifyPayloads && !s.payloadsMatch(observed, match, f != nil) {
		return Unresolved, statecontrol.ErrRejected
	}
	return match, nil
}

// Both sides passed the restart assembler, including unique live IDs. Ignore
// top-level row order only. Compare sealed bytes as well as their contexts.
func matchesImage(got *snapshot, want statecontrol.HydratedState) bool {
	if got.Control != want.Control || got.Audit != want.Audit || !reflect.DeepEqual(got.Endpoint, want.Endpoint) ||
		len(got.Principals) != len(want.Principals) || len(got.keys) != len(want.Credentials) {
		return false
	}
	for _, k := range want.Credentials {
		if !reflect.DeepEqual(got.keys[k.ID], k) {
			return false
		}
	}
	principals := make(map[string]statecontrol.Principal, len(got.Principals))
	for _, p := range got.Principals {
		principals[p.ID] = p
	}
	for _, p := range want.Principals {
		if !reflect.DeepEqual(principals[p.ID], p) {
			return false
		}
	}
	return true
}
