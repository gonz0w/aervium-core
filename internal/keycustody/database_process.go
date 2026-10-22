// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"os"
	"sync"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

func emptyDatabasePipe(n int, e error) bool {
	return (n == 0 || n == -1) && (e == syscall.EAGAIN || e == syscall.EWOULDBLOCK)
}

func reserveDatabaseCheck(current int) (int, bool) {
	if current < 0 || current >= databaseworker.MaxChecks {
		return current, false
	}
	return current + 1, true
}

// Ready completion channels do not win over an expired original attempt. This
// final check is required even after select chose every ready join result.
func databaseJoinLive(original, attempt context.Context) bool {
	return original != nil && attempt != nil && original.Err() == nil && attempt.Err() == nil
}

type databaseSources interface {
	open(context.Context) error
	revalidate() error
	close() error
}
type databaseChild interface {
	start(context.Context, []byte) (databaseworker.Response, error)
	verify(context.Context) (databaseworker.Response, error)
	close(context.Context) error
}

type databaseProcess struct {
	operation                sync.Mutex
	closeOnce                sync.Once
	ctx                      context.Context
	sources                  databaseSources
	child                    databaseChild
	attempted, ready, closed bool
	closeErr                 error
}

func newHeldDatabaseWorker() heldDatabaseWorker { return &databaseProcess{} }

func (p *databaseProcess) open(ctx context.Context, config *durableconfig.Config, identity *localidentity.Plan, initial localidentity.Credentials) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if p.attempted || p.closed || databaseAdmission(ctx, os.Environ()) != nil {
		return errIdentityOwner
	}
	p.attempted = true
	d, _ := ctx.Deadline() // databaseAdmission requires the original finite deadline.
	packet, e := databaseworker.WriterRequest(config, identity, initial, d)
	if e != nil {
		return errIdentityOwner
	}
	p.ctx = ctx
	// Retain all partial sources/process/pipe state before first acquisition.
	p.sources = newDatabaseSources(config)
	if p.sources == nil || p.sources.open(ctx) != nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	p.child = newDatabaseChild(p.sources)
	if p.child == nil || p.sources.revalidate() != nil {
		return errIdentityOwner
	}
	response, e := p.child.start(ctx, packet)
	if e != nil {
		return e
	}
	if response == databaseworker.Busy {
		if ctx.Err() != nil || p.sources.revalidate() != nil {
			return errIdentityOwner
		}
		return databaseworker.ErrBusy
	}
	if response != databaseworker.Ready || ctx.Err() != nil || p.sources.revalidate() != nil {
		return errIdentityOwner
	}
	p.ready = true
	return nil
}

func (p *databaseProcess) revalidate(ctx context.Context) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if p.closed || !p.ready || ctx == nil || ctx != p.ctx || ctx.Err() != nil || p.sources == nil || p.sources.revalidate() != nil || p.child == nil {
		return errIdentityOwner
	}
	response, e := p.child.verify(ctx)
	if e != nil || response != databaseworker.Checked || ctx.Err() != nil || p.sources.revalidate() != nil {
		return errIdentityOwner
	}
	return nil
}

func (p *databaseProcess) close() error {
	p.closeOnce.Do(func() {
		p.operation.Lock()
		defer p.operation.Unlock()
		p.closed = true
		if p.child != nil && p.child.close(p.ctx) != nil {
			p.closeErr = errIdentityLifetimeShutdown
		}
		if p.closeErr == nil && p.ready && p.ctx != nil && p.ctx.Err() == nil && p.sources != nil && p.sources.revalidate() != nil {
			p.closeErr = errIdentityLifetimeShutdown
		}
		if p.closeErr == nil && p.sources != nil {
			if p.sources.close() != nil {
				p.closeErr = errIdentityLifetimeShutdown
			}
		}
		if p.closeErr != nil {
			retainIdentityShutdown(p)
			return
		}
		p.child = nil
		p.sources = nil
	})
	return p.closeErr
}
