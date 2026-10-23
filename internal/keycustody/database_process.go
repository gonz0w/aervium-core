// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/servicephase"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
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

func databaseAttemptDeadline(ctx context.Context, now time.Time) (time.Time, error) {
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, errIdentityOwner
	}
	d, ok := ctx.Deadline()
	if !ok || !now.Before(d) {
		return time.Time{}, errIdentityOwner
	}
	cap := now.Add(5 * time.Second)
	if d.Before(cap) {
		cap = d
	}
	return cap, nil
}
func databaseAttemptLive(ctx context.Context, deadline, now time.Time) bool {
	return ctx != nil && ctx.Err() == nil && !deadline.IsZero() && now.Before(deadline)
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
	operation                     sync.Mutex
	closeOnce                     sync.Once
	ctx                           context.Context
	sources                       databaseSources
	child                         databaseChild
	attempted, ready, closed      bool
	closeErr                      error
	installerOwner                *installerStorageState
	freshFlow                     *databaseFreshFlow
	inspected                     *statecontrol.Binding
	runtimeBinding                *statecontrol.Binding
	schemaInstall, installEntered bool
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
	if servicephase.From(ctx) != nil {
		packet, e = databaseworker.ServiceRequest(config, identity, initial, d)
	}
	if e != nil {
		return errIdentityOwner
	}
	return p.openPacket(ctx, config, packet)
}

func newHeldInstallerWorker(owner *installerStorageState) heldInstallerWorker {
	return &databaseProcess{installerOwner: owner}
}

func (p *databaseProcess) openInstaller(ctx context.Context, config *durableconfig.Config, initial localidentity.Credentials, binding databaseworker.InstallerBinding) error {
	p.operation.Lock()
	defer p.operation.Unlock()
	if p.attempted || p.closed || p.installerOwner == nil || databaseAdmission(ctx, os.Environ()) != nil || !installerRoot(initial, initial) {
		return errIdentityOwner
	}
	p.attempted = true
	owner := p.installerOwner
	selected, selectErr := owner.config.Values()
	values, valueErr := config.Values()
	if selectErr != nil || valueErr != nil || selected != values || owner.lifetime == nil || owner.lifetime.state == nil || ctx != owner.lifetime.state.ctx || !installerRoot(owner.initial, initial) || !owner.nativeReady || owner.native == nil || owner.guardSources() != nil {
		return errIdentityOwner
	}
	provenance, sourceErr := owner.native.Snapshot()
	if sourceErr != nil || provenance.SystemIdentifier != binding.SystemIdentifier || provenance.Postmaster.PID != binding.ListenerPID || owner.guardSources() != nil {
		return errIdentityOwner
	}
	d, _ := ctx.Deadline()
	packet, err := databaseworker.InstallerRequest(config, initial, binding, d)
	if p.schemaInstall {
		packet, err = databaseworker.InstallRequest(config, initial, binding, d)
	}
	if err != nil {
		return errIdentityOwner
	}
	return p.openPacket(ctx, config, packet)
}

// Both routes use exactly the same process/pipe/source cleanup boundary. The
// installer adds its ORIGINAL parent native guards inside every child handoff.
func (p *databaseProcess) openPacket(ctx context.Context, config *durableconfig.Config, packet []byte) error {
	p.ctx = ctx
	// Retain all partial sources/process/pipe state before first acquisition.
	p.sources = newDatabaseSources(config)
	if p.installerOwner != nil {
		p.sources = &installerDatabaseSources{installed: p.sources, owner: p.installerOwner}
	}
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

// Fixed private composition only, never a caller-supplied validity callback.
type installerDatabaseSources struct {
	installed databaseSources
	owner     *installerStorageState
}

func (s *installerDatabaseSources) open(ctx context.Context) error {
	if s.owner == nil || s.installed == nil || s.owner.lifetime == nil || s.owner.lifetime.state == nil || ctx != s.owner.lifetime.state.ctx || s.owner.guardSources() != nil {
		return errIdentityOwner
	}
	if err := s.installed.open(ctx); err != nil {
		return err
	}
	return s.revalidate()
}
func (s *installerDatabaseSources) revalidate() error {
	if s.owner == nil || s.installed == nil || s.owner.guardSources() != nil || s.installed.revalidate() != nil || s.owner.guardSources() != nil {
		return errIdentityOwner
	}
	return nil
}
func (s *installerDatabaseSources) close() error {
	if s.installed == nil {
		return errIdentityOwner
	}
	return s.installed.close()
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
