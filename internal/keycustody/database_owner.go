// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"os"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Concrete installed-worker sources and the original process are owned by the
// same identity lifetime BEFORE acquisition. No caller supplies a guard/process.
type heldDatabaseWorker interface {
	open(context.Context, *durableconfig.Config, *localidentity.Plan, localidentity.Credentials) error
	revalidate(context.Context) error
	close() error
}

// The finite writer prefix stops before authoritative catalog/cluster and key
// admission. It is not an operator command, durable runtime or installer owner.
type databasePrefix struct{ owner *identityOwner }

func (databasePrefix) String() string     { return "[database admission prefix redacted]" }
func (p databasePrefix) GoString() string { return p.String() }

func newWriterDatabasePrefix(ctx context.Context, path string) (*databasePrefix, error) {
	if databaseAdmission(ctx, os.Environ()) != nil {
		return nil, errIdentityOwner
	}
	o, e := admitControlPath(ctx, path, identityWriter, true, true, nil)
	if e != nil {
		return nil, e
	}
	return &databasePrefix{owner: o}, nil
}

// Refuse inherited PG configuration before any parent source acquisition. The
// fixed child environment cannot silently sanitize a rejected parent request.
func databaseAdmission(ctx context.Context, env []string) error {
	if ctx == nil || ctx.Err() != nil || durableconfig.CheckEnvironment(env) != nil {
		return errIdentityOwner
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 60*time.Second {
		return errIdentityOwner
	}
	return nil
}

func (s *identityOwnerState) constructDatabase(ctx context.Context, config *durableconfig.Config) error {
	s.database = newHeldDatabaseWorker()
	s.barrier("before-database-worker")
	if s.database == nil || ctx.Err() != nil || s.guard() != nil {
		return errIdentityOwner
	}
	if e := s.database.open(ctx, config, s.plan, s.initial); e != nil {
		return e
	}
	s.databaseReady = true
	s.barrier("after-database-worker")
	return s.guard()
}
func (s *identityOwnerState) checkDatabase() error {
	if !s.databaseReady {
		return nil
	}
	if s.database == nil || s.database.revalidate(s.lifetime.state.ctx) != nil {
		return errIdentityOwner
	}
	return nil
}

func (p *databasePrefix) revalidate() error {
	if p == nil || p.owner == nil || p.owner.state == nil {
		return errIdentityOwner
	}
	s := p.owner.state
	if !s.databaseRequested || !s.databaseReady {
		if e := p.owner.close(); e != nil {
			return e
		}
		return errIdentityOwner
	}
	return p.owner.revalidate()
}

func (p *databasePrefix) close() error {
	if p == nil || p.owner == nil || p.owner.state == nil {
		return errIdentityOwner
	}
	s := p.owner.state
	// Graceful DB shutdown happens under the original LIVE operation budget.
	// The lifetime's cancellation cleanup cannot invent a fresh SQL deadline.
	if _, e := s.lifetime.begin(); e == nil {
		var failure error
		if s.database == nil || s.database.close() != nil {
			failure = errIdentityLifetimeShutdown
		}
		if e = s.lifetime.finish(failure); e != nil {
			return ownerResult(e)
		}
	}
	return p.owner.close()
}
