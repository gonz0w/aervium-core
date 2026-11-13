// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// This is a finite private source owner, not a service, admission receipt or
// public encryption API. The fixed constructor has no supplied operations and
// refuses before acquisition while native catalog/transaction activation is off.
type durablePrivateOwner struct{ state *durablePrivateState }
type durablePrivateState struct {
	operation           sync.Mutex
	prefix              *databasePrefix
	ops                 durablePrivateOperations
	ctx                 context.Context
	binding             statecontrol.Binding
	loaded              statecontrol.HydratedState
	material            *durablePrivateMaterial
	clock               durablePrivateClock
	lastOrdinal         uint32
	attemptedGeneration uint64
	ready               bool
	closed              bool
	closeErr            error
	failed              atomic.Bool
}
type durablePrivateMaterial struct {
	signing  map[string]string
	ca, leaf *ecdsa.PrivateKey
	cursor   [32]byte
}

func (durablePrivateOwner) String() string        { return "[finite private custody owner redacted]" }
func (v durablePrivateOwner) GoString() string    { return v.String() }
func (durablePrivateMaterial) String() string     { return "[private restart material redacted]" }
func (v durablePrivateMaterial) GoString() string { return v.String() }
func (m *durablePrivateMaterial) discard() {
	if m == nil {
		return
	}
	clear(m.signing)
	m.signing = nil
	m.ca, m.leaf = nil, nil
	clear(m.cursor[:])
}

// The interface is private and used solely for pure ownership tests. Production
// installs exactly durableOriginalOperations over its newly retained prefix;
// callers cannot supply a DB acknowledgement, key handler, clock or guard.
type durablePrivateOperations interface {
	begin() (context.Context, error)
	finish(error) error
	guard() error
	transaction(context.Context, databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error)
	openKey(context.Context) error
	checkMaterial(context.Context, statecontrol.HydratedState, statecontrol.UTC) (*durablePrivateMaterial, error)
	seal(context.Context, *durableSealTicket, []byte) ([]byte, error)
	now() time.Time
	close() error
}
type durableKeyHandler interface {
	openPrivateKey(context.Context, localidentity.Credentials) error
	checkPrivateMaterial(context.Context, localidentity.Credentials, statecontrol.HydratedState, statecontrol.UTC) (*durablePrivateMaterial, error)
	sealPrivate(context.Context, localidentity.Credentials, *durableSealTicket, []byte) ([]byte, error)
}
type durableOriginalOperations struct{ prefix *databasePrefix }

func (o durableOriginalOperations) owner() *identityOwnerState {
	if o.prefix == nil || o.prefix.owner == nil {
		return nil
	}
	return o.prefix.owner.state
}
func (o durableOriginalOperations) begin() (context.Context, error) {
	s := o.owner()
	if s == nil || s.lifetime == nil {
		return nil, errIdentityOwner
	}
	return s.lifetime.begin()
}
func (o durableOriginalOperations) finish(e error) error {
	s := o.owner()
	if s == nil {
		return errIdentityLifetimeShutdown
	}
	return s.lifetime.finish(e)
}
func (o durableOriginalOperations) guard() error {
	s := o.owner()
	if s == nil {
		return errIdentityOwner
	}
	return s.guard()
}
func (o durableOriginalOperations) transaction(ctx context.Context, q databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	s := o.owner()
	if s == nil {
		return databaseworker.TransactionResult{}, statecontrol.HydratedState{}, errIdentityOwner
	}
	db, ok := s.database.(*databaseProcess)
	if !ok {
		return databaseworker.TransactionResult{}, statecontrol.HydratedState{}, errIdentityOwner
	}
	return db.transaction(ctx, q)
}
func (o durableOriginalOperations) handler() (durableKeyHandler, localidentity.Credentials, error) {
	s := o.owner()
	if s == nil {
		return nil, localidentity.Credentials{}, errIdentityOwner
	}
	h, ok := s.controls.(durableKeyHandler)
	if !ok {
		return nil, localidentity.Credentials{}, errIdentityOwner
	}
	return h, s.initial, nil
}
func (o durableOriginalOperations) openKey(ctx context.Context) error {
	h, c, e := o.handler()
	if e != nil {
		return e
	}
	return h.openPrivateKey(ctx, c)
}
func (o durableOriginalOperations) checkMaterial(ctx context.Context, state statecontrol.HydratedState, at statecontrol.UTC) (*durablePrivateMaterial, error) {
	h, c, e := o.handler()
	if e != nil {
		return nil, e
	}
	return h.checkPrivateMaterial(ctx, c, state, at)
}
func (o durableOriginalOperations) seal(ctx context.Context, t *durableSealTicket, plain []byte) ([]byte, error) {
	h, c, e := o.handler()
	if e != nil {
		return nil, e
	}
	return h.sealPrivate(ctx, c, t, plain)
}
func (durableOriginalOperations) now() time.Time { return time.Now() }
func (o durableOriginalOperations) close() error {
	if o.prefix == nil {
		return errIdentityOwner
	}
	return o.prefix.close()
}

func newDurablePrivateOwner(ctx context.Context, path string) (*durablePrivateOwner, error) {
	if !databaseworker.DurableActivationAvailable() || databaseAdmission(ctx, nil) != nil {
		return nil, errIdentityOwner
	}
	prefix, e := newWriterDatabasePrefix(ctx, path)
	if e != nil {
		return nil, e
	}
	s := &durablePrivateState{prefix: prefix, ops: durableOriginalOperations{prefix: prefix}}
	o := &durablePrivateOwner{state: s}
	e = s.run(false, func(work context.Context) error {
		config := prefix.owner.state.plan // The original admitted plan remains held.
		if config == nil {
			return errIdentityOwner
		}
		original := prefix.owner.state.controls
		// The fixed original control holder supplies the installed account; no key
		// header, request environment or caller-provided expected binding is used.
		account, e := privateControlAccount(work, original)
		if e != nil {
			return e
		}
		result, _, e := s.ops.transaction(work, databaseworker.TransactionRequest{Action: databaseworker.DiscoverState, Binding: statecontrol.Binding{Account: account}})
		if e != nil || !durableConfirmed(result, databaseworker.DiscoverState) || result.Binding.Account != account || result.Binding.Environment == ([16]byte{}) {
			return errIdentityLifetimeShutdown
		}
		s.binding = result.Binding
		if s.ops.guard() != nil {
			return errIdentityOwner
		}
		result, state, e := s.ops.transaction(work, databaseworker.TransactionRequest{Action: databaseworker.LoadState, Binding: s.binding})
		if e != nil || !durableConfirmed(result, databaseworker.LoadState) || state.Control.Binding != s.binding {
			return errIdentityLifetimeShutdown
		}
		s.loaded = state
		s.lastOrdinal = state.Control.Attempts
		if s.clock.initialize(state.Control.Watermark) != nil || s.ops.guard() != nil || s.ops.openKey(work) != nil || s.ops.guard() != nil {
			return errIdentityOwner
		}
		at, e := s.confirmTime(work)
		if e != nil {
			return e
		}
		s.material, e = s.ops.checkMaterial(work, s.loaded, at)
		if e != nil || s.material == nil || s.ops.guard() != nil {
			return errIdentityOwner
		}
		s.ready = true
		return nil
	})
	if e != nil {
		return nil, e
	}
	return o, nil
}

// This private fixed accessor returns public account metadata only. Native and
// unsupported definitions live with their original held controls, not callers.
type privateAccountSource interface {
	privateAccount(context.Context) ([12]byte, error)
}

func privateControlAccount(ctx context.Context, h heldControlSources) ([12]byte, error) {
	p, ok := h.(privateAccountSource)
	if !ok {
		return [12]byte{}, errIdentityOwner
	}
	return p.privateAccount(ctx)
}
func durableConfirmed(r databaseworker.TransactionResult, a databaseworker.TransactionAction) bool {
	return r.Action == a && r.Code == databaseworker.TransactionOK && r.Commit == statecontrol.Committed
}
func privateLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}

func (s *durablePrivateState) run(requireReady bool, fn func(context.Context) error) (result error) {
	if s == nil || !s.operation.TryLock() {
		return errIdentityOwner
	}
	defer s.operation.Unlock()
	if s.ops == nil || s.failed.Load() || requireReady && !s.ready {
		return errIdentityOwner
	}
	work, e := s.ops.begin()
	if e != nil {
		s.invalidate()
		if errors.Is(e, errIdentityLifetimeShutdown) {
			retainIdentityShutdown(s)
		}
		return ownerResult(e)
	}
	s.ctx = work
	// A recoverable panic burns private one-use state and keeps the original root;
	// fatal entropy/runtime termination is not promised recoverable by this code.
	defer func() {
		if recover() != nil {
			s.invalidate()
			retainIdentityShutdown(s)
			_ = s.ops.finish(errIdentityLifetimeShutdown)
			result = errIdentityLifetimeShutdown
		}
	}()
	failure := error(nil)
	if !privateLive(work) || s.ops.guard() != nil || !privateLive(work) {
		failure = errIdentityOwner
	} else {
		failure = fn(work)
	}
	if failure == nil && (!privateLive(work) || s.ops.guard() != nil || !privateLive(work)) {
		failure = errIdentityOwner
	}
	if failure != nil {
		s.invalidate()
		if errors.Is(failure, errIdentityLifetimeShutdown) {
			retainIdentityShutdown(s)
		}
	}
	if e = s.ops.finish(failure); e != nil {
		s.invalidate()
		if errors.Is(e, errIdentityLifetimeShutdown) {
			retainIdentityShutdown(s)
		}
		return ownerResult(e)
	}
	if failure != nil {
		return ownerResult(failure)
	}
	return nil
}
func (s *durablePrivateState) invalidate() {
	s.failed.Store(true)
	s.ready = false
	s.material.discard()
	s.material = nil
	s.loaded = statecontrol.HydratedState{}
}
func (s *durablePrivateState) confirmTime(ctx context.Context) (statecontrol.UTC, error) {
	if !privateLive(ctx) || s.ops.guard() != nil || !privateLive(ctx) {
		return statecontrol.UTC{}, errIdentityOwner
	}
	at, e := s.clock.observe(s.ops.now())
	if e != nil {
		return statecontrol.UTC{}, errIdentityOwner
	}
	r, _, e := s.ops.transaction(ctx, databaseworker.TransactionRequest{Action: databaseworker.AdvanceTime, Binding: s.binding, Time: at})
	if e != nil || !durableConfirmed(r, databaseworker.AdvanceTime) || r.Time != at {
		return statecontrol.UTC{}, errIdentityLifetimeShutdown
	}
	if !privateLive(ctx) || s.ops.guard() != nil || !privateLive(ctx) || s.clock.confirm(at) != nil {
		return statecontrol.UTC{}, errIdentityOwner
	}
	return at, nil
}
func (o *durablePrivateOwner) checkActiveMaterial() error {
	if o == nil || o.state == nil {
		return errIdentityOwner
	}
	s := o.state
	return s.run(true, func(ctx context.Context) error {
		at, e := s.confirmTime(ctx)
		if e != nil {
			return e
		}
		m, e := s.ops.checkMaterial(ctx, s.loaded, at)
		if e != nil || m == nil {
			return errIdentityOwner
		}
		s.material.discard()
		s.material = m
		return nil
	})
}

// seal is only the private finite one-use mechanism. It has no product caller:
// fixed outer account-FOR-UPDATE authorization/context integration must precede
// every future invocation. A startup snapshot is not per-request authority; the
// compiled false catalog/transaction gate remains mandatory, not waived here.
func (o *durablePrivateOwner) seal(record secretformat.ID, purpose secretformat.Purpose, plain []byte) (sealed []byte, result error) {
	if o == nil || o.state == nil || record == (secretformat.ID{}) || purpose < secretformat.IAMSigning || purpose > secretformat.PaginationHMAC || len(plain) < 46 || len(plain) > 4112 {
		return nil, errIdentityOwner
	}
	s := o.state
	result = s.run(true, func(ctx context.Context) error {
		r, _, e := s.ops.transaction(ctx, databaseworker.TransactionRequest{Action: databaseworker.ReserveAttempt, Binding: s.binding, Key: statecontrol.KeyLifetime{ID: s.loaded.Control.ActiveKey.ID}})
		if e != nil || !durableConfirmed(r, databaseworker.ReserveAttempt) || r.Ordinal < 1 || r.Ordinal > 16777216 || r.Ordinal <= s.lastOrdinal {
			return errIdentityLifetimeShutdown
		}
		s.lastOrdinal = r.Ordinal
		if _, e = s.confirmTime(ctx); e != nil {
			return e
		}
		expected := secretformat.Context{Environment: secretformat.ID(s.binding.Environment), Account: string(s.binding.Account[:]), Record: record, WrappingKey: secretformat.ID(s.loaded.Control.ActiveKey.ID), Purpose: purpose}
		ticket := &durableSealTicket{state: &durableSealState{owner: s, ctx: ctx, expected: expected, ordinal: r.Ordinal}}
		defer ticket.burn()
		if s.ops.guard() != nil {
			return errIdentityOwner
		}
		sealed, e = s.ops.seal(ctx, ticket, plain)
		if e != nil || len(sealed) != 32+len(plain)+28 || !ticket.spent() {
			sealed = nil
			return errIdentityLifetimeShutdown
		}
		return nil
	})
	if result != nil {
		return nil, result
	}
	return sealed, nil
}
func (o *durablePrivateOwner) close() (result error) {
	if o == nil || o.state == nil {
		return errIdentityOwner
	}
	s := o.state
	s.operation.Lock()
	defer s.operation.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	s.invalidate()
	defer func() {
		if recover() != nil {
			s.closeErr = errIdentityLifetimeShutdown
			retainIdentityShutdown(s)
			result = s.closeErr
		}
	}()
	if s.ops == nil || s.ops.close() != nil {
		s.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(s)
		return s.closeErr
	}
	s.ops = nil
	s.prefix = nil
	s.ctx = nil
	return nil
}

// Clock floors are private to one original lifetime. Wall comparisons explicitly
// remove Go monotonic information; the original observation is retained only for
// local elapsed/deadline context, never serialized or synthesized into UTC.
type durablePrivateClock struct {
	local, committed          statecontrol.UTC
	original                  time.Time
	initialized, seen, failed bool
}

func (c *durablePrivateClock) initialize(stored statecontrol.UTC) error {
	if c.initialized || !privateUTC(stored) {
		c.failed = true
		return errIdentityOwner
	}
	c.committed = stored
	c.initialized = true
	return nil
}
func privateUTC(v statecontrol.UTC) bool {
	return v.Seconds >= 0 && v.Seconds <= 253402300799 && v.Nanoseconds >= 0 && v.Nanoseconds <= 999999999
}
func privateBefore(a, b statecontrol.UTC) bool {
	return a.Seconds < b.Seconds || a.Seconds == b.Seconds && a.Nanoseconds < b.Nanoseconds
}
func (c *durablePrivateClock) observe(now time.Time) (statecontrol.UTC, error) {
	wall := now.Round(0).UTC()
	nano := wall.Nanosecond()
	if nano < 0 || nano > 999999999 {
		c.failed = true
		return statecontrol.UTC{}, errIdentityOwner
	}
	pair := statecontrol.UTC{Seconds: wall.Unix(), Nanoseconds: int32(nano)}
	if !c.initialized || c.failed || !privateUTC(pair) || privateBefore(pair, c.committed) || c.seen && privateBefore(pair, c.local) {
		c.failed = true
		return statecontrol.UTC{}, errIdentityOwner
	}
	c.local = pair
	c.original = now
	c.seen = true
	return pair, nil
}
func (c *durablePrivateClock) confirm(at statecontrol.UTC) error {
	if c.failed || !c.initialized || !c.seen || at != c.local || privateBefore(at, c.committed) {
		c.failed = true
		return errIdentityOwner
	}
	c.committed = at
	return nil
}

type durableSealTicket struct{ state *durableSealState }
type durableSealState struct {
	owner    *durablePrivateState
	ctx      context.Context
	expected secretformat.Context
	ordinal  uint32
	used     atomic.Bool
}

func (t *durableSealTicket) spent() bool { return t != nil && t.state != nil && t.state.used.Load() }
func (t *durableSealTicket) burn() {
	if t != nil && t.state != nil {
		t.state.used.Store(true)
	}
}
func (t *durableSealTicket) consume(ctx context.Context, expected secretformat.Context) bool {
	if t == nil || t.state == nil {
		return false
	}
	s := t.state
	if !s.used.CompareAndSwap(false, true) {
		return false
	}
	return s.owner != nil && !s.owner.failed.Load() && s.owner.ready && ctx == s.ctx && ctx == s.owner.ctx && privateLive(ctx) && expected == s.expected && s.ordinal > 0 && s.ordinal <= 16777216 && s.ordinal == s.owner.lastOrdinal && expected.WrappingKey == secretformat.ID(s.owner.loaded.Control.ActiveKey.ID)
}

func privateAttempt(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if !privateLive(ctx) {
		return nil, nil, errIdentityOwner
	}
	original, _ := ctx.Deadline()
	limit := time.Now().Add(5 * time.Second)
	if original.Before(limit) {
		limit = original
	}
	work, cancel := context.WithDeadline(ctx, limit)
	return work, cancel, nil
}
