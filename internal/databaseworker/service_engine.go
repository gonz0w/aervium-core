// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"time"

	"github.com/gonz0w/aervium-core/internal/servicephase"
)

func (p *pgxDatabase) currentCeiling() time.Time {
	if p.plan.service {
		phase := servicephase.From(p.lifetime)
		if phase == nil {
			return time.Time{}
		}
		state, _, d, ok := phase.Snapshot()
		if !ok || state == servicephase.Idle || state == servicephase.Failed {
			return time.Time{}
		}
		return d
	}
	return p.deadline
}

// Only joined original connections can cross scheduling boundaries. This does
// not claim native admission or independent server cleanup qualification.
func (p *pgxDatabase) serviceIdle() bool {
	if p == nil || p.failed || p.closing.Load() || p.conn == nil || p.conn.IsClosed() || p.conn.PgConn().IsBusy() || p.conn.PgConn().TxStatus() != 'I' || p.transport == nil {
		return false
	}
	if p.transaction {
		return p.transactionWire != nil && p.transactionWire.complete()
	}
	return p.wire != nil && p.wire.complete()
}
func (p *pgxDatabase) serviceConnections() ([]*pgxDatabase, bool) {
	if !p.serviceIdle() || !p.locked || p.lockUncertain || p.transactions == nil {
		return nil, false
	}
	if p.exports == nil || p.exports.failed || p.exports.uncertain || p.exports.pending || p.exports.connection == nil || p.exports.connection.base == nil || !p.exports.connection.base.serviceIdle() {
		return nil, false
	}
	f := p.transactions
	if f.failed || f.uncertain || !f.bound || f.freshPhase != 0 || f.readPhase != 0 || f.outer == nil || f.bookkeeping == nil || !f.outer.base.serviceIdle() || !f.bookkeeping.base.serviceIdle() || f.outer.failed || f.bookkeeping.failed {
		return nil, false
	}
	return []*pgxDatabase{p, f.outer.base, f.bookkeeping.base, p.exports.connection.base}, true
}

// service is reachable only through the fixed writer-only dispatcher and the
// compiled native gate. The same four connections remain owned throughout.
func (p *pgxDatabase) service(ctx context.Context, v ServiceCommand) (result error) {
	p.operation.Lock()
	defer p.operation.Unlock()
	phase := servicephase.From(p.lifetime)
	defer func() {
		if result != nil {
			p.failed = true
			if phase != nil {
				phase.Fail()
			}
		}
	}()
	if !databaseStateCatalogAdmitted() || !p.plan.service || p.plan.administrator || ctx != p.lifetime || phase == nil || !validServiceCommand(v) {
		return ErrAdmission
	}
	connections, ok := p.serviceConnections()
	if !ok {
		return ErrAdmission
	}
	var e error
	switch v.Action {
	case PromoteService:
		e = phase.Promote()
	case BeginServiceEpoch:
		e = phase.BeginEpoch(v.Epoch, v.Deadline)
	case EndServiceEpoch:
		e = phase.EndEpoch(v.Epoch)
	case StopService:
		e = phase.Shutdown(v.Deadline)
	default:
		return ErrAdmission
	}
	if e != nil {
		return ErrAdmission
	}
	for _, original := range connections {
		if v.Action == BeginServiceEpoch || v.Action == StopService {
			if !original.transport.resetServiceBudget() {
				return ErrAdmission
			}
		}
		if !original.transport.idle() {
			return ErrAdmission
		}
	}
	return nil
}

// Phase budgets reset only with no original read/write in progress and complete
// validated frames. A prior read/profile failure can never be replenished.
func (t *databaseTransport) resetServiceBudget() bool {
	if t == nil || t.phase == nil || !t.readMu.TryLock() {
		return false
	}
	defer t.readMu.Unlock()
	if !t.writeMu.TryLock() {
		return false
	}
	defer t.writeMu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _, d, live := t.phase.Snapshot()
	if t.closing || !live || d.IsZero() || !time.Now().Before(d) {
		return false
	}
	if t.guard != nil {
		r := t.guard
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.failed || !r.done || r.start != r.end {
			return false
		}
		r.received, r.frames = 0, 0
	} else if t.frames != nil {
		if !t.frames.complete() {
			return false
		}
	} else {
		return false
	}
	t.rx, t.tx = 0, 0
	return true
}

func serviceSQLAllowed(ctx context.Context) bool {
	phase := servicephase.From(ctx)
	if phase == nil {
		return true
	}
	p, _, d, ok := phase.Snapshot()
	return ok && (p == servicephase.Startup || p == servicephase.Epoch || p == servicephase.Stopping) && !d.IsZero() && time.Now().Before(d)
}
