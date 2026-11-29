// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Pure ordering metadata only. Opaque byte arrays stand in for unexecuted crypto;
// no key, credential, certificate/profile parse/use, file, child or SQL occurs.
type provisionPureOps struct {
	ctx                                             context.Context
	binding                                         statecontrol.Binding
	keyID                                           statecontrol.KeyLifetime
	packet                                          statecontrol.FreshState
	calls                                           []string
	fail                                            string
	ordinal                                         uint32
	badCommit, lateOrdinal, unspent, cleanupUnknown bool
}

func (f *provisionPureOps) call(name string) error {
	f.calls = append(f.calls, name)
	if f.fail == name {
		return errIdentityOwner
	}
	return nil
}
func (f *provisionPureOps) begin() (context.Context, error) { return f.ctx, f.call("begin") }
func (f *provisionPureOps) guard() error                    { return nil }
func (f *provisionPureOps) seed(context.Context) (statecontrol.Binding, error) {
	return f.binding, f.call("seed")
}
func (f *provisionPureOps) files(context.Context) error { return f.call("files") }
func (f *provisionPureOps) budget() bool                { return f.call("budget") == nil }
func (f *provisionPureOps) wrapping(context.Context) (statecontrol.KeyLifetime, error) {
	return f.keyID, f.call("wrapping")
}
func (f *provisionPureOps) key() error { return f.call("key") }
func (f *provisionPureOps) bootstrap(context.Context, statecontrol.UTC) (statecontrol.FreshState, error) {
	return f.packet, f.call("bootstrap")
}
func (f *provisionPureOps) transaction(_ context.Context, q databaseworker.TransactionRequest) (databaseworker.TransactionResult, error) {
	name := map[databaseworker.TransactionAction]string{databaseworker.InspectFresh: "inspect", databaseworker.RegisterFresh: "register", databaseworker.AdvanceTime: "time", databaseworker.ReserveAttempt: "reserve"}[q.Action]
	r := databaseworker.TransactionResult{Action: q.Action, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}
	if q.Action == databaseworker.AdvanceTime {
		r.Time = q.Time
	}
	if q.Action == databaseworker.ReserveAttempt {
		f.ordinal++
		r.Ordinal = f.ordinal
		if f.lateOrdinal {
			r.Ordinal = 0
		}
	}
	return r, f.call(name)
}
func (f *provisionPureOps) fresh(_ context.Context, q databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error) {
	name := map[databaseworker.FreshAction]string{databaseworker.BeginFresh: "outer-begin", databaseworker.PrepareFresh: "prepare", databaseworker.CommitFresh: "commit"}[q.Action]
	r := databaseworker.FreshResult{Action: q.Action, Code: databaseworker.FreshStaged, Commit: statecontrol.NoCommitAttempt}
	h := statecontrol.HydratedState{}
	if q.Action == databaseworker.CommitFresh {
		r.Code = databaseworker.FreshCommitted
		r.Commit = statecontrol.Committed
		h.Control = statecontrol.RestartControl{Binding: f.binding, ActiveKey: f.keyID, Attempts: f.ordinal, Watermark: q.Time}
		if f.badCommit {
			h.Control.Attempts++
		}
	}
	return r, h, f.call(name)
}
func (f *provisionPureOps) seal(ctx context.Context, ticket *installerSealTicket, index int) ([]byte, error) {
	if e := f.call(fmt.Sprintf("seal%d", index)); e != nil {
		return nil, e
	}
	if !f.unspent && !ticket.consume(ctx, ticket.state.expected) {
		return nil, errIdentityOwner
	}
	return make([]byte, 106), nil
}
func (f *provisionPureOps) audit(context.Context, *statecontrol.FreshState, statecontrol.UTC) error {
	return f.call("audit")
}
func (f *provisionPureOps) checkCommitted(context.Context, statecontrol.HydratedState, statecontrol.FreshState, statecontrol.UTC) error {
	return f.call("material")
}
func (f *provisionPureOps) profile() error { return f.call("profile") }
func (*provisionPureOps) now() time.Time   { return time.Unix(20, 7) }
func (f *provisionPureOps) end(error) error {
	_ = f.call("end")
	if f.cleanupUnknown {
		return errIdentityLifetimeShutdown
	}
	return nil
}
func provisionPureAttempt(t *testing.T) (*installerProvision, *provisionPureOps) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	f := &provisionPureOps{ctx: ctx, binding: statecontrol.Binding{Environment: [16]byte{1}}, keyID: statecontrol.KeyLifetime{ID: [16]byte{2}, Slot: 1}}
	copy(f.binding.Account[:], "000000000001")
	f.packet.Binding = f.binding
	f.packet.Key = f.keyID
	f.packet.Signing.Context = secretformat.Context{Environment: secretformat.ID(f.binding.Environment), Account: string(f.binding.Account[:]), Record: secretformat.ID{3}, WrappingKey: secretformat.ID(f.keyID.ID), Purpose: secretformat.IAMSigning}
	for i := range f.packet.EndpointSecrets {
		f.packet.EndpointSecrets[i].RecordID = [16]byte{byte(i + 4)}
		f.packet.EndpointSecrets[i].Purpose = uint16(i + 3)
	}
	p := &installerProvision{ops: f}
	t.Cleanup(func() {
		identityShutdownRoots.Lock()
		delete(identityShutdownRoots.held, p)
		identityShutdownRoots.Unlock()
	})
	return p, f
}
func TestInstallerProvisionPureFixedSequenceAndSingleAttempt(t *testing.T) {
	p, f := provisionPureAttempt(t)
	if e := p.run(); e != nil {
		t.Fatal(e)
	}
	want := []string{"begin", "seed", "inspect", "files", "budget", "wrapping", "key", "register", "outer-begin", "time", "bootstrap", "reserve", "time", "seal0", "reserve", "time", "seal1", "reserve", "time", "seal2", "reserve", "time", "seal3", "audit", "prepare", "time", "commit", "material", "profile", "end"}
	if !slices.Equal(f.calls, want) || !p.committed || !p.finished || p.lastOrdinal != 4 {
		t.Fatalf("fixed stages changed: %v", f.calls)
	}
	if p.run() == nil || len(f.calls) != len(want) {
		t.Fatal("copied original attempt resumed")
	}
}
func TestInstallerProvisionPureEveryFailedStageWithholdsProfile(t *testing.T) {
	for _, stage := range []string{"seed", "inspect", "files", "budget", "wrapping", "key", "register", "outer-begin", "time", "bootstrap", "reserve", "seal0", "seal1", "seal2", "seal3", "audit", "prepare", "commit", "material", "profile"} {
		t.Run(stage, func(t *testing.T) {
			p, f := provisionPureAttempt(t)
			f.fail = stage
			if p.run() == nil {
				t.Fatal("failed stage succeeded")
			}
			if stage != "profile" && slices.Contains(f.calls, "profile") {
				t.Fatal("profile followed failed stage")
			}
			if !p.finished || f.calls[len(f.calls)-1] != "end" {
				t.Fatal("owned end missing")
			}
			if slices.Index(f.calls, stage) < slices.Index(f.calls, "wrapping") && p.entered {
				t.Fatal("preflight failure entered key effects")
			}
		})
	}
}
func TestInstallerProvisionPureCommitOrdinalAndOneUseRefusals(t *testing.T) {
	for _, mode := range []string{"commit-metadata", "ordinal", "unspent", "cleanup"} {
		t.Run(mode, func(t *testing.T) {
			p, f := provisionPureAttempt(t)
			f.badCommit = mode == "commit-metadata"
			f.lateOrdinal = mode == "ordinal"
			f.unspent = mode == "unspent"
			f.cleanupUnknown = mode == "cleanup"
			e := p.run()
			if e == nil {
				t.Fatal("unconfirmed result delivered")
			}
			if mode != "cleanup" && slices.Contains(f.calls, "profile") {
				t.Fatal("invalid capability reached profile")
			}
			if mode == "cleanup" && !errors.Is(e, errIdentityLifetimeShutdown) {
				t.Fatal("cleanup uncertainty downgraded")
			}
		})
	}
}
func TestInstallerProvisionPureNullGateAndBudget(t *testing.T) {
	if databaseworker.DurableActivationAvailable() {
		t.Fatal("requires null native gate")
	}
	if path, e := provisionInstalled(context.Background(), "/never-opened"); e == nil || path != "" {
		t.Fatal("operational admission bypassed")
	}
	if provisionRemainingChecks != 54 || provisionRemainingChecks > databaseworker.MaxChecks {
		t.Fatal("finite cap changed")
	}
}

func TestInstallerProvisionPureTicketCopiesShareOneReservation(t *testing.T) {
	p, f := provisionPureAttempt(t)
	p.ctx = f.ctx
	p.entered = true
	p.registered = true
	p.begun = true
	p.lastOrdinal = 1
	if p.clock.initialize(statecontrol.UTC{Seconds: 20, Nanoseconds: 7}) != nil {
		t.Fatal("clock")
	}
	at, e := p.clock.observe(time.Unix(20, 7))
	if e != nil || p.clock.confirm(at) != nil {
		t.Fatal("confirmed time")
	}
	expected := f.packet.Signing.Context
	original := installerSealTicket{state: &installerSealState{owner: p, ctx: f.ctx, expected: expected, ordinal: 1}}
	copyTicket := original
	if !copyTicket.consume(f.ctx, expected) || original.consume(f.ctx, expected) || !original.state.consumed.Load() {
		t.Fatal("ticket copy reused one reservation")
	}
}
