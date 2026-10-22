// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Literal public metadata / private fake lifecycle only. No parser, key or
// credential use, cryptography, native/file/helper/child/database operation runs.
type statusPureOps struct {
	ctx                           context.Context
	binding                       statecontrol.Binding
	calls                         []string
	fail                          string
	cleanupUnknown, unknownResult bool
	wall                          time.Time
	when                          func(string)
}

func (f *statusPureOps) call(name string) error {
	f.calls = append(f.calls, name)
	if f.when != nil {
		f.when(name)
	}
	if f.fail == name {
		return errIdentityOwner
	}
	return nil
}
func (f *statusPureOps) begin() (context.Context, error) { return f.ctx, f.call("begin") }
func (f *statusPureOps) guard() error                    { return f.call("guard") }
func (f *statusPureOps) account(context.Context) ([12]byte, error) {
	return f.binding.Account, f.call("account")
}
func (f *statusPureOps) transaction(_ context.Context, q databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	name := "discover"
	if q.Action == databaseworker.LoadState {
		name = "load"
	} else if q.Action != databaseworker.DiscoverState {
		return databaseworker.TransactionResult{}, statecontrol.HydratedState{}, errIdentityOwner
	}
	r := databaseworker.TransactionResult{Action: q.Action, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed, Binding: f.binding}
	if f.unknownResult {
		r.Commit = statecontrol.CommitUnknown
	}
	h := statecontrol.HydratedState{Control: statecontrol.RestartControl{Binding: f.binding, ActiveKey: statecontrol.KeyLifetime{ID: [16]byte{2}, Slot: 1}, Watermark: statecontrol.UTC{Seconds: 20, Nanoseconds: 7}}}
	return r, h, f.call(name)
}
func (f *statusPureOps) keys(context.Context, statecontrol.HydratedState) error {
	return f.call("key-availability")
}
func (f *statusPureOps) public(context.Context, statecontrol.HydratedState, statecontrol.UTC) error {
	return f.call("public-certificates")
}
func (f *statusPureOps) profile(context.Context, statecontrol.HydratedState) error {
	return f.call("protected-profile")
}
func (f *statusPureOps) now() time.Time { return f.wall }
func (f *statusPureOps) end(error) error {
	_ = f.call("positive-close")
	if f.cleanupUnknown {
		return errIdentityLifetimeShutdown
	}
	return nil
}
func statusPureFixture(t *testing.T) (*durableStatus, *statusPureOps) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	f := &statusPureOps{ctx: ctx, binding: statecontrol.Binding{Environment: [16]byte{1}}, wall: time.Unix(20, 7)}
	copy(f.binding.Account[:], "000000000001")
	s := &durableStatus{ops: f, action: ctx}
	t.Cleanup(func() { forgetIdentityShutdownFixture(s) })
	return s, f
}
func TestDurableStatusPureReadOnlySequenceAndDeletedBootstrapAllowed(t *testing.T) {
	s, f := statusPureFixture(t)
	if e := s.run(); e != nil {
		t.Fatal(e)
	}
	want := []string{"begin", "guard", "account", "guard", "discover", "guard", "load", "guard", "key-availability", "guard", "guard", "public-certificates", "guard", "protected-profile", "guard", "positive-close"}
	if !reflect.DeepEqual(f.calls, want) || !s.finished {
		t.Fatal("readonly fixed sequence changed")
	}
	// Fake full hydration has no original live bootstrap user/credential. Status
	// never calls decrypt, AdvanceTime, ReserveAttempt, repair or another provider.
	before := len(f.calls)
	if s.run() != errIdentityOwner || len(f.calls) != before {
		t.Fatal("finished observation replayed")
	}
}
func TestDurableStatusPureEveryBoundaryWithholdsCompatible(t *testing.T) {
	for _, name := range []string{"begin", "guard", "account", "discover", "load", "key-availability", "public-certificates", "protected-profile"} {
		t.Run(name, func(t *testing.T) {
			s, f := statusPureFixture(t)
			f.fail = name
			if s.run() == nil {
				t.Fatal("failed observation compatible")
			}
			if name != "begin" && f.calls[len(f.calls)-1] != "positive-close" {
				t.Fatal("original close omitted")
			}
		})
	}
	s, f := statusPureFixture(t)
	f.wall = time.Unix(20, 6)
	if s.run() == nil {
		t.Fatal("stored floor regression compatible")
	}
	for _, call := range f.calls {
		if call == "public-certificates" || call == "protected-profile" {
			t.Fatal("time failure continued protected observations")
		}
	}
}
func TestDurableStatusPureUnknownAndCancellationRetain(t *testing.T) {
	for _, mode := range []string{"unknown-result", "cleanup", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s, f := statusPureFixture(t)
			f.unknownResult = mode == "unknown-result"
			f.cleanupUnknown = mode == "cleanup"
			if mode == "cancel" {
				ctx, cancel := context.WithCancel(f.ctx)
				defer cancel()
				f.ctx = ctx
				f.when = func(name string) {
					if name == "public-certificates" {
						cancel()
					}
				}
			}
			e := s.run()
			if e == nil {
				t.Fatal("uncertain observation compatible")
			}
			if mode != "cancel" && !errors.Is(e, errIdentityLifetimeShutdown) {
				t.Fatal("uncertain cleanup/status downgraded")
			}
			if mode == "unknown-result" {
				for _, name := range f.calls {
					if name == "load" || name == "protected-profile" {
						t.Fatal("unknown commit continued")
					}
				}
			}
		})
	}
}
func TestDurableStatusPureFinalProfileChangeAndLateCleanupRefuse(t *testing.T) {
	t.Run("retained-profile-changed", func(t *testing.T) {
		s, f := statusPureFixture(t)
		// The original holder's final guard revalidates the retained profile,
		// including bytes/edge, after its initial protected parse succeeded.
		f.when = func(name string) {
			if name == "protected-profile" {
				f.fail = "guard"
			}
		}
		if s.run() == nil || f.calls[len(f.calls)-1] != "positive-close" {
			t.Fatal("changed retained profile compatible or original close omitted")
		}
	})
	t.Run("late-positive-close", func(t *testing.T) {
		s, f := statusPureFixture(t)
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		f.ctx = ctx
		s.action = ctx
		f.when = func(name string) {
			if name == "positive-close" {
				cancel()
			}
		}
		if s.run() == nil || !s.finished {
			t.Fatal("positive cleanup renewed whole observation budget")
		}
	})
	t.Run("positive-owner-close", func(t *testing.T) {
		s, f := statusPureFixture(t)
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		f.ctx = ctx
		// A confirmed original close cancels its owner wrapper; the finite
		// caller action remains live and may still report compatibility.
		f.when = func(name string) {
			if name == "positive-close" {
				cancel()
			}
		}
		if s.run() != nil || !s.finished {
			t.Fatal("positive owner close mistaken for action expiration")
		}
	})
}
func TestDurableStatusPureClockAndBeforeParseRefusals(t *testing.T) {
	for _, test := range []struct {
		stored statecontrol.UTC
		wall   time.Time
		valid  bool
	}{
		{statecontrol.UTC{}, time.Unix(0, 0), true}, {statecontrol.UTC{Seconds: 20, Nanoseconds: 7}, time.Unix(20, 7), true},
		{statecontrol.UTC{Seconds: 20, Nanoseconds: 7}, time.Unix(20, 6), false}, {statecontrol.UTC{Seconds: -1}, time.Unix(20, 0), false},
		{statecontrol.UTC{}, time.Unix(-1, 0), false},
	} {
		_, e := statusWall(test.stored, test.wall)
		if (e == nil) != test.valid {
			t.Fatal("wall metadata normalized or floor ignored")
		}
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if statusInstalled(ctx, "/never-opened") == nil || statusPublicCertificates(ctx, statecontrol.HydratedState{}, statecontrol.UTC{}) == nil {
			t.Fatal("null gate/unbounded observation reached effects")
		}
	}
	var profile *operatorprotocol.Profile
	if profile.CheckPublicBinding(nil, [16]byte{}, nil) != operatorprotocol.ErrProtocol {
		t.Fatal("missing profile provided public binding")
	}
}
