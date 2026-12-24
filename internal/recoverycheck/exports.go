// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"github.com/gonz0w/aervium-core/internal/auditcopy"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Exports selects detached copies for one staged change. The stage supplies
// the binding and last source sequence. First must be independently known.
type Exports struct {
	First         uint64
	Before, After []auditcopy.Copy
}

func (Exports) String() string     { return "[recovery exports redacted]" }
func (e Exports) GoString() string { return e.String() }

// VerifyRestoreExports rebuilds the proposed reset and matches its exact
// audit pair. Matching copies cannot establish commit or the resulting state.
func (s *KeyStage) VerifyRestoreExports(keys KeySet, c Change, f FreshAuthority, e Exports) error {
	return s.verifyExports(keys, c, &f, e)
}

// VerifyRotationExports checks the original rotation proposal against copies.
func (s *KeyStage) VerifyRotationExports(keys KeySet, c Change, e Exports) error {
	return s.verifyExports(keys, c, nil, e)
}

func (s *KeyStage) verifyExports(keys KeySet, c Change, f *FreshAuthority, e Exports) error {
	proposal, err := s.build(keys, c, f)
	if err != nil {
		return statecontrol.ErrRejected
	}
	w := auditcopy.Window{Binding: s.source.Control.Binding, First: e.First, Last: s.source.Audit.Records}
	pair := [2][]byte{proposal.Pair[0].Canonical, proposal.Pair[1].Canonical}
	action := "RotateWrappingKey"
	if f != nil {
		action = "Restore"
	}
	if _, err := w.CompareProposal(e.Before, e.After, action, pair); err != nil {
		return statecontrol.ErrRejected
	}
	return nil
}
