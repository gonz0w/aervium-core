// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Pure scheduling fake: no AEAD, key/certificate generation or decoding, original
// control/identity syscall, process, SQL, filesystem or socket operation occurs.
type privatePureOps struct {
	beginErr                                        error
	guardHook                                       func()
	badTime                                         bool
	ctx                                             context.Context
	cancel                                          context.CancelFunc
	calls                                           []string
	ordinal                                         uint32
	unknown, cancelReserve, panicSeal, closeUnknown bool
	sealCalls, closeCalls                           int
	tickets                                         []*durableSealTicket
}

func (f *privatePureOps) begin() (context.Context, error) {
	f.calls = append(f.calls, "begin")
	return f.ctx, f.beginErr
}
func (f *privatePureOps) finish(e error) error {
	f.calls = append(f.calls, "finish")
	if e != nil {
		if errors.Is(e, errIdentityLifetimeShutdown) {
			return e
		}
		return errIdentityLifetime
	}
	return nil
}
func (f *privatePureOps) guard() error {
	f.calls = append(f.calls, "guard")
	if f.guardHook != nil {
		f.guardHook()
	}
	return nil
}
func (f *privatePureOps) transaction(_ context.Context, q databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	r := databaseworker.TransactionResult{Action: q.Action, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}
	switch q.Action {
	case databaseworker.ReserveAttempt:
		f.calls = append(f.calls, "reserve")
		f.ordinal++
		r.Ordinal = f.ordinal
		if f.cancelReserve {
			f.cancel()
		}
	case databaseworker.AdvanceTime:
		f.calls = append(f.calls, "time")
		r.Time = q.Time
		if f.badTime {
			r.Time.Seconds++
		}
	default:
		return r, statecontrol.HydratedState{}, errIdentityOwner
	}
	if f.unknown {
		r.Code = databaseworker.TransactionUnknown
		r.Commit = statecontrol.CommitUnknown
	}
	return r, statecontrol.HydratedState{}, nil
}
func (f *privatePureOps) openKey(context.Context) error { f.calls = append(f.calls, "key"); return nil }
func (f *privatePureOps) checkMaterial(context.Context, statecontrol.HydratedState, statecontrol.UTC) (*durablePrivateMaterial, error) {
	f.calls = append(f.calls, "material")
	return &durablePrivateMaterial{signing: map[string]string{"fake": "no-key"}, cursor: [32]byte{1}}, nil
}
func (f *privatePureOps) seal(ctx context.Context, ticket *durableSealTicket, plain []byte) ([]byte, error) {
	f.calls = append(f.calls, "seal")
	f.tickets = append(f.tickets, ticket)
	if !ticket.consume(ctx, ticket.state.expected) {
		return nil, errIdentityOwner
	}
	f.sealCalls++
	if f.panicSeal {
		panic("synthetic ownership panic")
	}
	return make([]byte, 60+len(plain)), nil
}
func (*privatePureOps) now() time.Time { return time.Unix(20, 7) }
func (f *privatePureOps) close() error {
	f.closeCalls++
	if f.closeUnknown {
		return errIdentityLifetimeShutdown
	}
	return nil
}
func privatePureOwner(t *testing.T) (*durablePrivateOwner, *privatePureOps) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	f := &privatePureOps{ctx: ctx, cancel: cancel}
	s := &durablePrivateState{ops: f, ctx: ctx, ready: true, binding: statecontrol.Binding{Environment: [16]byte{1}}, material: &durablePrivateMaterial{signing: map[string]string{"fake": "no-key"}, cursor: [32]byte{1}}}
	copy(s.binding.Account[:], "123456789012")
	s.loaded.Control = statecontrol.RestartControl{Binding: s.binding, ActiveKey: statecontrol.KeyLifetime{ID: [16]byte{2}, Slot: 1}}
	if s.clock.initialize(statecontrol.UTC{Seconds: 10}) != nil {
		t.Fatal("clock fixture")
	}
	t.Cleanup(func() {
		cancel()
		s.invalidate()
		identityShutdownRoots.Lock()
		delete(identityShutdownRoots.held, s)
		identityShutdownRoots.Unlock()
	})
	return &durablePrivateOwner{state: s}, f
}
func TestDurablePrivatePureClockFloorAndStickyRegression(t *testing.T) {
	var c durablePrivateClock
	if c.initialize(statecontrol.UTC{}) != nil {
		t.Fatal("zero floor is ordinary timestamp")
	}
	at, e := c.observe(time.Unix(0, 0))
	if e != nil || at != (statecontrol.UTC{}) || c.confirm(at) != nil {
		t.Fatal("zero observation confused with absent")
	}
	at, e = c.observe(time.Unix(20, 1))
	if e != nil || c.confirm(at) != nil {
		t.Fatal("forward pair not confirmed")
	}
	if _, e = c.observe(time.Unix(30, 1)); e != nil {
		t.Fatal("forward local floor")
	}
	if _, e = c.observe(time.Unix(25, 1)); e == nil {
		t.Fatal("rollback above DB but below local floor admitted")
	}
	if _, e = c.observe(time.Unix(40, 1)); e == nil {
		t.Fatal("clock correction revived failed lifetime")
	}
	if c.initialize(statecontrol.UTC{}) == nil {
		t.Fatal("clock floor reset allowed")
	}
	var d durablePrivateClock
	_ = d.initialize(statecontrol.UTC{Seconds: 5})
	now := time.Now()
	pair, e := d.observe(now)
	if e != nil || pair.Seconds != now.Round(0).UTC().Unix() || d.original != now {
		t.Fatal("original observation/wall stripping changed")
	}
}
func TestDurablePrivatePureConfirmedOneUseAndCopies(t *testing.T) {
	o, f := privatePureOwner(t)
	copyOwner := *o
	sealed, e := o.seal(secretformat.ID{3}, secretformat.IAMSigning, make([]byte, 46))
	if e != nil || len(sealed) != 106 || f.ordinal != 1 || f.sealCalls != 1 {
		t.Fatal("confirmed sequence did not reach one synthetic seal")
	}
	ticket := *f.tickets[0]
	if ticket.consume(f.ctx, ticket.state.expected) || !ticket.spent() {
		t.Fatal("copy revived consumed reservation")
	}
	var important []string
	for _, call := range f.calls {
		if call == "reserve" || call == "time" || call == "seal" {
			important = append(important, call)
		}
	}
	if !slices.Equal(important, []string{"reserve", "time", "seal"}) {
		t.Fatal("reservation and fresh independent time ordering changed")
	}
	if _, e = copyOwner.seal(secretformat.ID{4}, secretformat.STSSigning, make([]byte, 46)); e != nil || f.ordinal != 2 || f.sealCalls != 2 {
		t.Fatal("separate request did not require separate increment")
	}
}
func TestDurablePrivatePureUnknownAndCancellationNeverSeal(t *testing.T) {
	for _, kind := range []string{"unknown", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			o, f := privatePureOwner(t)
			f.unknown = kind == "unknown"
			f.cancelReserve = kind == "cancel"
			if _, e := o.seal(secretformat.ID{3}, secretformat.IAMSigning, make([]byte, 46)); e == nil || f.ordinal != 1 || f.sealCalls != 0 || !o.state.failed.Load() {
				t.Fatal("uncertain/cancelled increment authorized seal")
			}
			before := len(f.calls)
			if _, e := o.seal(secretformat.ID{3}, secretformat.IAMSigning, make([]byte, 46)); e == nil || len(f.calls) != before {
				t.Fatal("failed original owner replayed")
			}
			if kind == "unknown" {
				identityShutdownRoots.Lock()
				_, retained := identityShutdownRoots.held[o.state]
				identityShutdownRoots.Unlock()
				if !retained {
					t.Fatal("unknown original outcome not strongly retained")
				}
			}
		})
	}
}
func TestDurablePrivatePurePanicBurnsAndDropsMaterial(t *testing.T) {
	o, f := privatePureOwner(t)
	old := o.state.material
	f.panicSeal = true
	if _, e := o.seal(secretformat.ID{3}, secretformat.IAMSigning, make([]byte, 46)); e != errIdentityLifetimeShutdown || f.sealCalls != 1 || !f.tickets[0].spent() || !o.state.failed.Load() {
		t.Fatal("panic did not burn original one-use state")
	}
	if old.signing != nil || old.ca != nil || old.leaf != nil || old.cursor != ([32]byte{}) || o.state.material != nil {
		t.Fatal("terminal owner retained private material references")
	}
}
func TestDurablePrivatePureExactContextMismatchBurns(t *testing.T) {
	o, f := privatePureOwner(t)
	expected := secretformat.Context{Environment: secretformat.ID(o.state.binding.Environment), Account: "123456789012", Record: secretformat.ID{3}, WrappingKey: secretformat.ID{2}, Purpose: secretformat.IAMSigning}
	o.state.lastOrdinal = 1
	for _, bad := range []string{"context", "owner", "ordinal"} {
		ticket := &durableSealTicket{state: &durableSealState{owner: o.state, ctx: f.ctx, expected: expected, ordinal: 1}}
		ctx := f.ctx
		want := expected
		if bad == "context" {
			want.Record[0] = 4
		}
		if bad == "owner" {
			ctx = context.Background()
		}
		if bad == "ordinal" {
			ticket.state.ordinal = 2
		}
		if ticket.consume(ctx, want) || !ticket.spent() || ticket.consume(f.ctx, expected) {
			t.Fatal("mismatch did not burn original private ticket")
		}
	}
}
func TestDurablePrivatePureMaterialAndCleanupBoundaries(t *testing.T) {
	o, f := privatePureOwner(t)
	old := o.state.material
	if o.checkActiveMaterial() != nil || o.state.material == nil || old.signing != nil {
		t.Fatal("fresh time/material check did not replace private references")
	}
	if o.close() != nil || o.state.ops != nil || o.state.prefix != nil || f.closeCalls != 1 {
		t.Fatal("confirmed closure retained source references")
	}
	if o.close() != nil || f.closeCalls != 1 {
		t.Fatal("close retried original operation")
	}
	unknown, ops := privatePureOwner(t)
	ops.closeUnknown = true
	if unknown.close() != errIdentityLifetimeShutdown || unknown.state.ops == nil {
		t.Fatal("unknown cleanup dropped ownership")
	}
	if unknown.close() != errIdentityLifetimeShutdown || ops.closeCalls != 1 {
		t.Fatal("unknown cleanup retried")
	}
}
func TestDurablePrivatePureDefaultGateAndRedaction(t *testing.T) {
	if databaseworker.DurableActivationAvailable() {
		t.Fatal("native catalog gate unexpectedly enabled")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if owner, e := newDurablePrivateOwner(ctx, "/not-opened"); owner != nil || e == nil {
		t.Fatal("fixed constructor failed closed admission")
	}
	o, f := privatePureOwner(t)
	for _, v := range []any{*o, *o.state.material} {
		if fmt.Sprintf("%v", v) != fmt.Sprintf("%#v", v) {
			t.Fatal("private formatting not redacted")
		}
	}
	before := len(f.calls)
	if _, e := o.seal(secretformat.ID{}, secretformat.IAMSigning, make([]byte, 46)); e == nil || len(f.calls) != before {
		t.Fatal("invalid metadata reached private operations")
	}
}

func TestDurablePrivatePureBeginFailureDiscardsAndRetains(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		o, f := privatePureOwner(t)
		old := o.state.material
		f.beginErr = errIdentityLifetime
		if shutdown {
			f.beginErr = errIdentityLifetimeShutdown
		}
		if o.checkActiveMaterial() == nil || !o.state.failed.Load() || o.state.ready || o.state.material != nil || old.signing != nil || old.cursor != ([32]byte{}) {
			t.Fatal("begin failure retained live private material")
		}
		if slices.Contains(f.calls, "finish") {
			t.Fatal("unacquired operation finished")
		}
		if shutdown {
			identityShutdownRoots.Lock()
			_, ok := identityShutdownRoots.held[o.state]
			identityShutdownRoots.Unlock()
			if !ok {
				t.Fatal("begin shutdown not retained")
			}
		}
	}
}

type privateLateContext struct {
	context.Context
	deadline time.Time
}

func (c *privateLateContext) Deadline() (time.Time, bool) { return c.deadline, true }
func TestDurablePrivatePureLateFinalGuardCannotAdmit(t *testing.T) {
	o, f := privatePureOwner(t)
	work := &privateLateContext{Context: f.ctx, deadline: time.Now().Add(30 * time.Second)}
	f.ctx = work
	o.state.ctx = work
	guards := 0
	f.guardHook = func() {
		guards++
		if guards == 4 {
			work.deadline = time.Now().Add(-time.Nanosecond)
		}
	}
	if o.checkActiveMaterial() == nil || !o.state.failed.Load() || o.state.material != nil || guards != 4 || work.Err() != nil {
		t.Fatal("late-ready final guard beat explicit wall deadline")
	}
}
func TestDurablePrivatePureExactTimeAndOrdinalNeverReconciled(t *testing.T) {
	for _, kind := range []string{"time", "ordinal"} {
		o, f := privatePureOwner(t)
		if kind == "time" {
			f.badTime = true
		} else {
			o.state.lastOrdinal = 1
		}
		if _, e := o.seal(secretformat.ID{3}, secretformat.IAMSigning, make([]byte, 46)); e != errIdentityLifetimeShutdown || f.sealCalls != 0 || f.ordinal != 1 || !o.state.failed.Load() {
			t.Fatal("mismatched acknowledgement reached private use")
		}
		if slices.Contains(f.calls, "seal") {
			t.Fatal("later query rescued unknown private attempt")
		}
	}
}

func TestDurablePrivatePureConcurrentCopiesClose(t *testing.T) {
	o, f := privatePureOwner(t)
	start := make(chan struct{})
	var joined sync.WaitGroup
	joined.Add(9)
	closed := make(chan error, 1)
	for i := 0; i < 8; i++ {
		copyOwner := *o
		go func() {
			defer joined.Done()
			<-start
			for n := 0; n < 100; n++ {
				_ = copyOwner.checkActiveMaterial()
			}
		}()
	}
	go func() { defer joined.Done(); <-start; closed <- o.close() }()
	close(start)
	joined.Wait()
	if e := <-closed; e != nil || f.closeCalls != 1 || !o.state.failed.Load() || o.state.ops != nil {
		t.Fatal("copied calls did not serialize original closure")
	}
}
