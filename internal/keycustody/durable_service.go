// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/servicephase"
)

// Private fixed composition. The original native catalog gate still refuses
// before acquisition. No handler/clock/key/source or activation receipt enters
// this constructor, and no public command registers this owner.
type durableServiceOwner struct {
	operation sync.Mutex
	private   *durablePrivateOwner
	ops       *durableServiceOperations
}

func newDurableServiceOwner(ctx context.Context, path string) (*durableServiceOwner, error) {
	if !databaseworker.DurableActivationAvailable() || ctx == nil || ctx.Err() != nil {
		return nil, errIdentityOwner
	}
	d := time.Now().Add(60 * time.Second)
	if parent, ok := ctx.Deadline(); ok && parent.Before(d) {
		d = parent
	}
	phase, err := servicephase.New(ctx, d)
	if err != nil {
		return nil, errIdentityOwner
	}
	private, err := newDurablePrivateOwner(phase, path)
	if err != nil {
		phase.Fail()
		return nil, err
	}
	original := durableOriginalOperations{prefix: private.state.prefix}
	work, err := original.begin()
	if err != nil {
		phase.Fail()
		_ = private.close()
		return nil, ownerResult(err)
	}
	db, ok := original.owner().database.(*databaseProcess)
	failure := error(nil)
	if !ok || work != db.ctx || original.guard() != nil || db.serviceTransition(databaseworker.ServiceCommand{Action: databaseworker.PromoteService}) != nil {
		failure = errIdentityLifetimeShutdown
	}
	if err = original.finish(failure); err != nil {
		phase.Fail()
		_ = private.close()
		return nil, ownerResult(err)
	}
	ceiling, _ := ctx.Deadline()
	ops := &durableServiceOperations{durablePrivateOperations: original, phase: phase, database: db, ceiling: ceiling}
	private.state.ops = ops
	return &durableServiceOwner{private: private, ops: ops}, nil
}

// This wrapper supplies scheduling only. Every operation still uses the original
// lifetime, SQL guard, keys, persisted clock, and one-use mechanisms. Request
// cancellation is checked at each boundary; no request can replace the original
// context or renew an in-flight SQL/cleanup bound.
type serviceDatabase interface {
	serviceTransition(databaseworker.ServiceCommand) error
}

type durableServiceOperations struct {
	durablePrivateOperations
	phase    *servicephase.Context
	database serviceDatabase
	ceiling  time.Time
	request  context.Context
	epoch    uint64
}

func (o *durableServiceOperations) requestLive() bool {
	if o.request == nil || o.request.Err() != nil {
		return false
	}
	if d, ok := o.request.Deadline(); ok && !time.Now().Before(d) {
		return false
	}
	return true
}
func (o *durableServiceOperations) begin() (context.Context, error) {
	if !o.requestLive() || o.phase == nil || o.database == nil {
		return nil, errIdentityOwner
	}
	work, err := o.durablePrivateOperations.begin()
	if err != nil {
		return nil, err
	}
	d := time.Now().Add(5 * time.Second)
	if requested, ok := o.request.Deadline(); ok && requested.Before(d) {
		d = requested
	}
	if !o.ceiling.IsZero() && o.ceiling.Before(d) {
		d = o.ceiling
	}
	// Overflow is refused by the original phase controller; never wrap/replay.
	next := o.epoch + 1
	if o.database.serviceTransition(databaseworker.ServiceCommand{Action: databaseworker.BeginServiceEpoch, Epoch: next, Deadline: d}) != nil || !o.requestLive() {
		o.phase.Fail()
		return nil, o.durablePrivateOperations.finish(errIdentityLifetimeShutdown)
	}
	o.epoch = next
	return work, nil
}
func (o *durableServiceOperations) guard() error {
	if !o.requestLive() || o.durablePrivateOperations.guard() != nil || !o.requestLive() {
		return errIdentityOwner
	}
	return nil
}
func (o *durableServiceOperations) finish(failure error) error {
	if failure == nil && (!o.requestLive() || o.database.serviceTransition(databaseworker.ServiceCommand{Action: databaseworker.EndServiceEpoch, Epoch: o.epoch}) != nil || !o.requestLive()) {
		failure = errIdentityLifetimeShutdown
	}
	if failure != nil {
		o.phase.Fail()
		return o.durablePrivateOperations.finish(errIdentityLifetimeShutdown)
	}
	return o.durablePrivateOperations.finish(nil)
}
func (o *durableServiceOperations) close() error {
	d := time.Now().Add(5 * time.Second)
	if !o.ceiling.IsZero() && o.ceiling.Before(d) {
		d = o.ceiling
	}
	if o.phase == nil || o.database == nil || o.database.serviceTransition(databaseworker.ServiceCommand{Action: databaseworker.StopService, Deadline: d}) != nil {
		if o.phase != nil {
			o.phase.Fail()
		}
		retainIdentityShutdown(o)
		return errIdentityLifetimeShutdown
	}
	if o.durablePrivateOperations.close() != nil || o.phase.Finish() != nil {
		o.phase.Fail()
		retainIdentityShutdown(o)
		return errIdentityLifetimeShutdown
	}
	return nil
}

// A fixed private operation demonstrates sustained restart material ownership;
// it is not a generic callback/Seal API or a product authentication handler.
func (o *durableServiceOwner) checkActiveMaterial(ctx context.Context) error {
	if o == nil || !o.operation.TryLock() {
		return errIdentityOwner
	}
	defer o.operation.Unlock()
	if o.private == nil || o.ops == nil || ctx == nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	o.ops.request = ctx
	defer func() { o.ops.request = nil }()
	return o.private.checkActiveMaterial()
}
func (o *durableServiceOwner) close() error {
	if o == nil {
		return errIdentityOwner
	}
	o.operation.Lock()
	defer o.operation.Unlock()
	if o.private == nil {
		return errIdentityOwner
	}
	return o.private.close()
}
