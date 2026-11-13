// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/servicephase"
)

// Scheduling-only fake. It never executes a child, crypto, SQL, native helper,
// file, credential or socket operation and cannot change the compiled gate.
type servicePureDatabase struct {
	phase   *servicephase.Context
	actions []databaseworker.ServiceAction
	fail    databaseworker.ServiceAction
}

func (f *servicePureDatabase) serviceTransition(q databaseworker.ServiceCommand) error {
	f.actions = append(f.actions, q.Action)
	if q.Action == f.fail {
		return errIdentityLifetimeShutdown
	}
	switch q.Action {
	case databaseworker.BeginServiceEpoch:
		return f.phase.BeginEpoch(q.Epoch, q.Deadline)
	case databaseworker.EndServiceEpoch:
		return f.phase.EndEpoch(q.Epoch)
	case databaseworker.StopService:
		return f.phase.Shutdown(q.Deadline)
	}
	return errIdentityOwner
}
func servicePureOperations(t *testing.T) (*durableServiceOperations, *privatePureOps, *servicePureDatabase) {
	t.Helper()
	phase, e := servicephase.New(context.Background(), time.Now().Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(phase.Fail)
	if phase.Promote() != nil {
		t.Fatal("promotion")
	}
	original := &privatePureOps{ctx: phase}
	db := &servicePureDatabase{phase: phase}
	ops := &durableServiceOperations{durablePrivateOperations: original, phase: phase, database: db, request: context.Background()}
	t.Cleanup(func() {
		identityShutdownRoots.Lock()
		delete(identityShutdownRoots.held, ops)
		identityShutdownRoots.Unlock()
	})
	return ops, original, db
}
func TestDurableServicePureSameOwnerEpochs(t *testing.T) {
	ops, original, db := servicePureOperations(t)
	for i := uint64(1); i <= 70; i++ {
		work, e := ops.begin()
		if e != nil || work != original.ctx || ops.epoch != i {
			t.Fatalf("begin %d: %v", i, e)
		}
		if ops.guard() != nil || ops.finish(nil) != nil {
			t.Fatalf("finish %d", i)
		}
		p, id, d, live := ops.phase.Snapshot()
		if !live || p != servicephase.Idle || id != i || !d.IsZero() {
			t.Fatal("not original idle owner")
		}
	}
	if len(db.actions) != 140 {
		t.Fatal("missing joined epoch pairs")
	}
	if ops.close() != nil || original.closeCalls != 1 {
		t.Fatal("single original close")
	}
	if ops.phase.Err() == nil {
		t.Fatal("shutdown did not end original owner")
	}
}
func TestDurableServicePureCancellationAndMissingAck(t *testing.T) {
	for _, where := range []string{"begin", "end", "request"} {
		t.Run(where, func(t *testing.T) {
			ops, _, db := servicePureOperations(t)
			if where == "begin" {
				db.fail = databaseworker.BeginServiceEpoch
			}
			_, err := ops.begin()
			if where == "begin" {
				if !errors.Is(err, errIdentityLifetimeShutdown) || ops.phase.Err() == nil {
					t.Fatal("missing begin ack renewed owner")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if where == "end" {
				db.fail = databaseworker.EndServiceEpoch
			}
			if where == "request" {
				c, cancel := context.WithCancel(context.Background())
				cancel()
				ops.request = c
			}
			if !errors.Is(ops.finish(nil), errIdentityLifetimeShutdown) || ops.phase.Err() == nil {
				t.Fatal("failed completion returned idle")
			}
			if ops.close() == nil {
				t.Fatal("failed operation borrowed shutdown budget")
			}
		})
	}
}
func TestDurableServicePureRequestBoundAndActivationRefusal(t *testing.T) {
	ops, _, _ := servicePureOperations(t)
	d := time.Now().Add(2 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	ops.request = ctx
	if _, e := ops.begin(); e != nil {
		t.Fatal(e)
	}
	_, _, bound, live := ops.phase.Snapshot()
	if !live || !bound.Equal(d) {
		t.Fatal("request bound expanded")
	}
	if ops.finish(nil) != nil {
		t.Fatal("finish")
	}
	if databaseworker.DurableActivationAvailable() {
		t.Fatal("test requires native refusal")
	}
	if owner, e := newDurableServiceOwner(context.Background(), "/not-opened"); e == nil || owner != nil {
		t.Fatal("native gate bypassed")
	}
	if new(databaseProcess).serviceTransition(databaseworker.ServiceCommand{Action: databaseworker.PromoteService}) == nil {
		t.Fatal("protocol gate bypassed")
	}
}

func TestDurableServicePurePrivateMaterialOperationUsesOriginalEpoch(t *testing.T) {
	ops, original, _ := servicePureOperations(t)
	private, _ := privatePureOwner(t)
	private.state.ops = ops
	private.state.ctx = original.ctx
	owner := &durableServiceOwner{private: private, ops: ops}
	for i := 0; i < 2; i++ {
		if owner.checkActiveMaterial(context.Background()) != nil {
			t.Fatal("fixed private operation did not retain original owner")
		}
	}
	if ops.epoch != 2 || private.state.material == nil || private.state.clock.committed.Seconds != 20 {
		t.Fatal("original material/clock not retained across operations")
	}
	first, second := owner.close(), owner.close()
	if first != nil || second != nil || original.closeCalls != 1 {
		t.Fatal("close was not original and single")
	}
}
