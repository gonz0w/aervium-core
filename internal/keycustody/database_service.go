// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/servicephase"
)

// These private operations reach only the original installed child. Scheduling
// acknowledgements cannot replace the parent's retained custody/native guards.
type serviceChild interface {
	service(context.Context, databaseworker.ServiceCommand, time.Time) error
	idleService(context.Context) error
}

func (p *databaseProcess) serviceTransition(q databaseworker.ServiceCommand) (result error) {
	if p == nil || !databaseworker.DurableActivationAvailable() {
		return errIdentityOwner
	}
	p.operation.Lock()
	defer p.operation.Unlock()
	phase := servicephase.From(p.ctx)
	defer func() {
		if result != nil && phase != nil {
			phase.Fail()
			p.ready, p.closeErr = false, errIdentityLifetimeShutdown
			retainIdentityShutdown(p)
		}
	}()
	child, ok := p.child.(serviceChild)
	if phase == nil || !ok || !p.ready || p.closed || p.installerOwner != nil || p.ctx.Err() != nil || p.sources == nil {
		return errIdentityLifetimeShutdown
	}
	// Idle has no SQL authority. Only this fixed transition can establish the
	// next bound, before either side sends SQL or resets an accounting window.
	switch q.Action {
	case databaseworker.BeginServiceEpoch:
		if phase.BeginEpoch(q.Epoch, q.Deadline) != nil {
			return errIdentityLifetimeShutdown
		}
	case databaseworker.StopService:
		if phase.Shutdown(q.Deadline) != nil {
			return errIdentityLifetimeShutdown
		}
	case databaseworker.PromoteService:
		state, _, _, live := phase.Snapshot()
		if !live || state != servicephase.Startup {
			return errIdentityLifetimeShutdown
		}
	case databaseworker.EndServiceEpoch:
		state, id, _, live := phase.Snapshot()
		if !live || state != servicephase.Epoch || id != q.Epoch {
			return errIdentityLifetimeShutdown
		}
	default:
		return errIdentityLifetimeShutdown
	}
	d, e := databaseAttemptDeadline(p.ctx, time.Now())
	if e != nil || p.sources.revalidate() != nil || child.service(p.ctx, q, d) != nil || !databaseAttemptLive(p.ctx, d, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(p.ctx, d, time.Now()) {
		return errIdentityLifetimeShutdown
	}
	// Keep the old bound through the final positive acknowledgement and source
	// inspection. Neither an elapsed operation nor an incomplete child can idle.
	if q.Action == databaseworker.PromoteService {
		if phase.Promote() != nil {
			return errIdentityLifetimeShutdown
		}
	} else if q.Action == databaseworker.EndServiceEpoch {
		if phase.EndEpoch(q.Epoch) != nil {
			return errIdentityLifetimeShutdown
		}
	}
	if q.Action == databaseworker.PromoteService || q.Action == databaseworker.EndServiceEpoch {
		if child.idleService(p.ctx) != nil {
			return errIdentityLifetimeShutdown
		}
	}
	return nil
}
