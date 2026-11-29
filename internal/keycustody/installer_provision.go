// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

var errProvisionRecovery = errors.New("durable provision failed; preserve original state for recovery")

// One original attempt; no exported constructor accepts operations, keys, clocks
// or detached admission receipts. The interface is solely a pure ordering seam.
type installerProvisionOperations interface {
	begin() (context.Context, error)
	guard() error
	seed(context.Context) (statecontrol.Binding, error)
	files(context.Context) error
	budget() bool
	wrapping(context.Context) (statecontrol.KeyLifetime, error)
	key() error
	bootstrap(context.Context, statecontrol.UTC) (statecontrol.FreshState, error)
	transaction(context.Context, databaseworker.TransactionRequest) (databaseworker.TransactionResult, error)
	fresh(context.Context, databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error)
	seal(context.Context, *installerSealTicket, int) ([]byte, error)
	audit(context.Context, *statecontrol.FreshState, statecontrol.UTC) error
	checkCommitted(context.Context, statecontrol.HydratedState, statecontrol.FreshState, statecontrol.UTC) error
	profile() error
	now() time.Time
	end(error) error
}

type installerProvision struct {
	ops                                                       installerProvisionOperations
	ctx                                                       context.Context
	binding                                                   statecontrol.Binding
	key                                                       statecontrol.KeyLifetime
	clock                                                     durablePrivateClock
	lastOrdinal                                               uint32
	entered, registered, begun, prepared, committed, finished bool
}

func (*installerProvision) String() string     { return "[original installer provision redacted]" }
func (p *installerProvision) GoString() string { return p.String() }

func (p *installerProvision) live() bool {
	return p != nil && privateLive(p.ctx) && !p.finished && p.ops != nil
}
func (p *installerProvision) guard() error {
	if !p.live() || p.ops.guard() != nil || !p.live() {
		return errIdentityOwner
	}
	return nil
}
func (p *installerProvision) transaction(q databaseworker.TransactionRequest) (databaseworker.TransactionResult, error) {
	if p.guard() != nil {
		return databaseworker.TransactionResult{}, errIdentityOwner
	}
	r, e := p.ops.transaction(p.ctx, q)
	if e != nil && r.Code == databaseworker.TransactionRejected && (r.Commit == statecontrol.NoCommitAttempt || r.Commit == statecontrol.RolledBack) {
		return r, errIdentityOwner
	}
	if e != nil || !durableConfirmed(r, q.Action) || p.guard() != nil {
		return r, errIdentityLifetimeShutdown
	}
	return r, nil
}
func (p *installerProvision) time() (statecontrol.UTC, error) {
	if p.guard() != nil {
		return statecontrol.UTC{}, errIdentityOwner
	}
	at, e := p.clock.observe(p.ops.now())
	if e != nil {
		return statecontrol.UTC{}, e
	}
	r, e := p.transaction(databaseworker.TransactionRequest{Action: databaseworker.AdvanceTime, Binding: p.binding, Time: at})
	if e != nil || r.Time != at || p.clock.confirm(at) != nil {
		return statecontrol.UTC{}, errIdentityLifetimeShutdown
	}
	return at, nil
}
func (p *installerProvision) fresh(q databaseworker.FreshRequest, code databaseworker.FreshCode, commit statecontrol.CommitState) (statecontrol.HydratedState, error) {
	if p.guard() != nil {
		return statecontrol.HydratedState{}, errIdentityOwner
	}
	r, h, e := p.ops.fresh(p.ctx, q)
	if e != nil && r.Code == databaseworker.FreshRejected && r.Commit == statecontrol.RolledBack {
		return statecontrol.HydratedState{}, errIdentityOwner
	}
	if e != nil || r.Action != q.Action || r.Code != code || r.Commit != commit || p.guard() != nil {
		return statecontrol.HydratedState{}, errIdentityLifetimeShutdown
	}
	return h, nil
}

// run is the actual fixed sequencing, shared with pure fault tests. No stage
// result, copied attempt or external caller can enter midway or invoke it twice.
func (p *installerProvision) run() (result error) {
	if p == nil || p.ops == nil || p.ctx != nil || p.finished {
		return errIdentityOwner
	}
	work, e := p.ops.begin()
	if e != nil {
		return e
	}
	p.ctx = work
	defer func() {
		if recover() != nil {
			result = errIdentityLifetimeShutdown
		}
		cleanup := func() (out error) {
			defer func() {
				if recover() != nil {
					out = errIdentityLifetimeShutdown
				}
			}()
			return p.ops.end(result)
		}()
		p.finished = true
		if cleanup != nil || errors.Is(result, errIdentityLifetimeShutdown) {
			result = errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
		} else if result != nil && p.entered {
			result = errProvisionRecovery
		}
	}()
	if p.guard() != nil {
		return errIdentityOwner
	}
	p.binding, e = p.ops.seed(work)
	if e != nil || p.binding.Environment == ([16]byte{}) || p.guard() != nil {
		return errIdentityOwner
	}
	if _, e = p.transaction(databaseworker.TransactionRequest{Action: databaseworker.InspectFresh, Binding: p.binding}); e != nil {
		return e
	}
	if p.ops.files(work) != nil || p.guard() != nil || !p.ops.budget() {
		return errIdentityOwner
	}
	p.entered = true // Sticky before the first wrapping/key-file stage; never retry.
	p.key, e = p.ops.wrapping(work)
	if e != nil || p.key.ID == ([16]byte{}) || p.key.Slot != 1 || p.guard() != nil || p.ops.key() != nil || p.guard() != nil {
		return errProvisionRecovery
	}
	if p.clock.initialize(statecontrol.UTC{}) != nil {
		return errIdentityOwner
	}
	at, e := p.clock.observe(p.ops.now())
	if e != nil {
		return e
	}
	if _, e = p.transaction(databaseworker.TransactionRequest{Action: databaseworker.RegisterFresh, Binding: p.binding, Key: p.key, Time: at}); e != nil || p.clock.confirm(at) != nil {
		return errProvisionRecovery
	}
	p.registered = true
	if _, e = p.fresh(databaseworker.FreshRequest{Action: databaseworker.BeginFresh, Binding: p.binding, Key: p.key}, databaseworker.FreshStaged, statecontrol.NoCommitAttempt); e != nil {
		return e
	}
	p.begun = true
	at, e = p.time()
	if e != nil {
		return e
	}
	packet, e := p.ops.bootstrap(work, at)
	if e != nil || packet.Binding != p.binding || packet.Key != p.key || p.guard() != nil {
		return errProvisionRecovery
	}
	for index := 0; index < 4; index++ {
		r, e := p.transaction(databaseworker.TransactionRequest{Action: databaseworker.ReserveAttempt, Binding: p.binding, Key: statecontrol.KeyLifetime{ID: p.key.ID}})
		if e != nil || r.Ordinal < 1 || r.Ordinal > 16777216 || r.Ordinal != p.lastOrdinal+1 {
			return errIdentityLifetimeShutdown
		}
		p.lastOrdinal = r.Ordinal
		if _, e = p.time(); e != nil {
			return e
		}
		expected := packet.Signing.Context
		if index > 0 {
			row := packet.EndpointSecrets[index-1]
			if row.Purpose < 3 || row.Purpose > 5 {
				return errIdentityOwner
			}
			expected = secretformat.Context{Environment: secretformat.ID(p.binding.Environment), Account: string(p.binding.Account[:]), Record: secretformat.ID(row.RecordID), WrappingKey: secretformat.ID(p.key.ID), Purpose: secretformat.Purpose(row.Purpose)}
		}
		if expected.Environment != secretformat.ID(p.binding.Environment) || expected.Account != string(p.binding.Account[:]) || expected.WrappingKey != secretformat.ID(p.key.ID) || expected.Record == (secretformat.ID{}) || expected.Purpose != []secretformat.Purpose{secretformat.IAMSigning, secretformat.TLSCA, secretformat.TLSLeaf, secretformat.PaginationHMAC}[index] {
			return errIdentityOwner
		}
		ticket := &installerSealTicket{state: &installerSealState{owner: p, ctx: work, expected: expected, ordinal: r.Ordinal}}
		defer ticket.state.used.Store(true)
		sealed, e := p.ops.seal(work, ticket, index)
		ticket.state.used.Store(true)
		if e != nil || len(sealed) < 106 || len(sealed) > 4172 || !ticket.state.consumed.Load() || p.guard() != nil {
			return errIdentityLifetimeShutdown
		}
		if index == 0 {
			packet.Signing.Bytes = sealed
		} else {
			packet.EndpointSecrets[index-1].Envelope = sealed
		}
	}
	if p.ops.audit(work, &packet, p.clock.committed) != nil || p.guard() != nil {
		return errIdentityOwner
	}
	if _, e = p.fresh(databaseworker.FreshRequest{Action: databaseworker.PrepareFresh, Binding: p.binding, State: &packet}, databaseworker.FreshStaged, statecontrol.NoCommitAttempt); e != nil {
		return e
	}
	p.prepared = true
	at, e = p.time()
	if e != nil {
		return e
	}
	h, e := p.fresh(databaseworker.FreshRequest{Action: databaseworker.CommitFresh, Binding: p.binding, Time: at}, databaseworker.FreshCommitted, statecontrol.Committed)
	if e != nil {
		return e
	}
	p.committed = true
	if h.Control.Binding != p.binding || h.Control.ActiveKey != p.key || h.Control.Attempts != p.lastOrdinal || h.Control.Watermark != at || p.ops.checkCommitted(work, h, packet, at) != nil || p.guard() != nil || p.ops.profile() != nil || p.guard() != nil {
		return errProvisionRecovery
	}
	return nil
}

type installerSealTicket struct{ state *installerSealState }
type installerSealState struct {
	owner          *installerProvision
	ctx            context.Context
	expected       secretformat.Context
	ordinal        uint32
	used, consumed atomic.Bool
}

func (t *installerSealTicket) consume(ctx context.Context, expected secretformat.Context) bool {
	if t == nil || t.state == nil || !t.state.used.CompareAndSwap(false, true) {
		return false
	}
	s := t.state
	p := s.owner
	if p == nil || !p.live() || ctx != s.ctx || ctx != p.ctx || expected != s.expected || !p.entered || !p.registered || !p.begun || p.prepared || p.committed || p.clock.failed || !p.clock.initialized || !p.clock.seen || p.clock.local != p.clock.committed || s.ordinal == 0 || s.ordinal != p.lastOrdinal {
		return false
	}
	s.consumed.Store(true)
	return true
}
