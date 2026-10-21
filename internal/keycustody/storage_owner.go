// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

var (
	errStorageAdmission = errors.New("storage admission rejected")
	errStorageBusy      = errors.New("environment ownership busy")
)

// All descriptors belong to the original shared lifetime before acquisition.
// No product caller supplies a filesystem proof, lock or replacement guard.
type heldStorageSources interface {
	open(*durableconfig.Config) error
	acquireEnvironmentLock() error
	revalidate() error
	close() error
}

// A configured-target prefix is deliberately distinct from a key-admitted
// control owner. It proves neither actual PostgreSQL storage provenance nor DB
// authority. No command/runtime caller is registered and it exposes no FD/key.
type storagePrefix struct{ owner *identityOwner }

func (storagePrefix) String() string     { return "[storage admission prefix redacted]" }
func (p storagePrefix) GoString() string { return p.String() }

func newWriterStoragePrefix(ctx context.Context, path string) (*storagePrefix, error) {
	o, err := admitOwnedControl(ctx, path, identityWriter, true, nil)
	if err != nil {
		return nil, err
	}
	return &storagePrefix{owner: o}, nil
}

func (s *identityOwnerState) constructStorage(ctx context.Context, config *durableconfig.Config) error {
	// Root even partial acquisition before the first native effect.
	s.storage = newHeldStorageSources()
	s.barrier("before-storage")
	if s.storage == nil || ctx.Err() != nil || s.guard() != nil {
		return errStorageAdmission
	}
	if err := s.storage.open(config); err != nil {
		return err
	}
	s.barrier("before-environment-lock")
	if ctx.Err() != nil || s.guard() != nil {
		return errStorageAdmission
	}
	if err := s.storage.acquireEnvironmentLock(); err != nil {
		return err
	}
	s.storageReady = true
	s.barrier("after-environment-lock")
	return s.guard()
}

func (s *identityOwnerState) checkStorage() error {
	// The initial identity/control guards precede target acquisition. Once
	// acquired, every retained guard requires that same original locked holder.
	if !s.storageReady {
		return nil
	}
	if s.storage == nil || s.storage.revalidate() != nil {
		return errStorageAdmission
	}
	return nil
}

func (p *storagePrefix) revalidate() error {
	if p == nil || p.owner == nil || p.owner.state == nil {
		return errStorageAdmission
	}
	s := p.owner.state
	if !s.storageRequested || !s.storageReady {
		if err := p.owner.close(); err != nil {
			return err
		}
		return errStorageAdmission
	}
	return p.owner.revalidate()
}

func (p *storagePrefix) close() error {
	if p == nil || p.owner == nil {
		return errStorageAdmission
	}
	return p.owner.close()
}
