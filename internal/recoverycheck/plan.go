// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"bytes"
	"math"
	"slices"

	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Rewrap identifies one retained record. Disable applies to retained IAM
// credentials on restore, including keys already inactive.
type Rewrap struct {
	From, To secretformat.Context
	Disable  bool
}

// Plan describes proposed record changes only. Retire removes live ciphertext,
// never immutable history. Fresh purposes require independently allocated IDs.
type Plan struct {
	Key                statecontrol.KeyLifetime
	Rewrap             []Rewrap
	Retire             []secretformat.Context
	Fresh              []secretformat.Purpose
	Consumed, Required uint32
}

func (Rewrap) String() string     { return "[rewrap redacted]" }
func (r Rewrap) GoString() string { return r.String() }
func (Plan) String() string       { return "[recovery plan redacted]" }
func (p Plan) GoString() string   { return p.String() }

// PlanRestore selects the authority reset and checks capacity for a complete
// replacement set. No count is a reservation or permission to use a key.
func (s *KeyStage) PlanRestore(observed KeySet) (*Plan, error) { return s.plan(observed, true) }

// PlanRotation preserves all identities and retained records.
func (s *KeyStage) PlanRotation(observed KeySet) (*Plan, error) { return s.plan(observed, false) }

func (s *KeyStage) plan(observed KeySet, reset bool) (*Plan, error) {
	if s == nil || s.source == nil || len(observed.History) != len(s.history)+1 {
		return nil, statecontrol.ErrRejected
	}
	var consumed uint32
	for _, row := range observed.History {
		if row.Key == s.registration.Key {
			consumed = row.Attempts
			break
		}
	}
	if s.checkReadback(observed, consumed) != nil {
		return nil, statecontrol.ErrRejected
	}
	p, err := recordPlan(s.source, s.registration.Key, reset)
	if err != nil || p.Required > maxAttempts-consumed {
		return nil, statecontrol.ErrRejected
	}
	p.Consumed = consumed
	return p, nil
}

func recordPlan(old *snapshot, key statecontrol.KeyLifetime, reset bool) (*Plan, error) {
	p := &Plan{Key: key}
	if reset {
		found := false
		for _, v := range old.Principals {
			if v.Kind == userKind && v.ID == old.Control.BootstrapID {
				found = true
				break
			}
		}
		if !found || old.Control.AllocationFloor == math.MaxUint64 || old.Endpoint.Lifetimes > 4096-3 || old.Endpoint.Certificates > 4096-2 {
			return nil, statecontrol.ErrRejected
		}
		p.Fresh = []secretformat.Purpose{secretformat.IAMSigning, secretformat.TLSCA, secretformat.TLSLeaf, secretformat.PaginationHMAC}
	}
	retain := func(from secretformat.Context) {
		to := from
		to.WrappingKey = key.ID
		p.Rewrap = append(p.Rewrap, Rewrap{From: from, To: to, Disable: reset})
	}
	for _, k := range old.Credentials {
		if reset && (k.Kind == session || k.OwnerID == old.Control.BootstrapID) {
			p.Retire = append(p.Retire, k.Secret.Context)
		} else {
			retain(k.Secret.Context)
		}
	}
	for i, purpose := range [...]secretformat.Purpose{secretformat.TLSCA, secretformat.TLSLeaf, secretformat.PaginationHMAC} {
		row := old.Endpoint.Secrets[i]
		ctx := secretformat.Context{Environment: row.Binding.Environment, Account: row.Binding.Account, Record: row.RecordID, WrappingKey: row.WrappingKeyID, Purpose: purpose}
		if reset {
			p.Retire = append(p.Retire, ctx)
		} else {
			retain(ctx)
		}
	}
	// Validated restart images have globally unique live record IDs.
	slices.SortFunc(p.Rewrap, func(a, b Rewrap) int { return bytes.Compare(a.From.Record[:], b.From.Record[:]) })
	slices.SortFunc(p.Retire, func(a, b secretformat.Context) int { return bytes.Compare(a.Record[:], b.Record[:]) })
	count := len(p.Rewrap) + len(p.Fresh)
	if count < 1 || count > 1203 {
		return nil, statecontrol.ErrRejected
	}
	p.Required = uint32(count)
	return p, nil
}
