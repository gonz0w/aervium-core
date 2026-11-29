// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"

	"github.com/gonz0w/aervium-core/internal/databaseworker"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// The concrete native implementation owns original descriptors and private key
// material. This interface stays inside custody; neither sources nor parsed
// config can be supplied by a product caller as proof. Unsupported hosts refuse.
type heldControlSources interface {
	openConfig(string) (*durableconfig.Config, error)
	openKey(string, uint32) error
	revalidate() error
	close() error
}

// Fixed private constructors compose held config and (writer only) key custody
// with the original live identity lifetime. No command or runtime caller is
// registered; native owner/config/key acceptance is still mandatory before use.
func newWriterControlOwner(ctx context.Context, path string) (*identityOwner, error) {
	return admitControlOwner(ctx, path, identityWriter, nil)
}

func newMigratorControlOwner(ctx context.Context, path string) (*identityOwner, error) {
	return admitControlOwner(ctx, path, identityMigrator, nil)
}

func admitControlOwner(ctx context.Context, path string, role identityRole, hook func(*identityOwnerState, string)) (*identityOwner, error) {
	return admitOwnedControl(ctx, path, role, false, hook)
}

func admitOwnedControl(ctx context.Context, path string, role identityRole, storageRequested bool, hook func(*identityOwnerState, string)) (*identityOwner, error) {
	return admitControlPath(ctx, path, role, storageRequested, false, hook)
}

func admitControlPath(ctx context.Context, path string, role identityRole, storageRequested, databaseRequested bool, hook func(*identityOwnerState, string)) (*identityOwner, error) {
	if ctx == nil || ctx.Err() != nil || (role != identityWriter && role != identityMigrator) {
		return nil, errIdentityOwner
	}
	if storageRequested && role != identityWriter {
		return nil, errStorageAdmission
	}
	if databaseRequested && (!storageRequested || role != identityWriter) {
		return nil, errIdentityOwner
	}
	if identityShutdownPending() {
		return nil, errIdentityLifetimeShutdown
	}
	// Reject root/taint/changed triplets before opening even public control data.
	// Exact installed UID/GID/group agreement follows on the retained config.
	initial, err := localidentity.CaptureCredentials()
	if err != nil || initial.Tainted || initial.RealUID == 0 || initial.RealUID != initial.EffectiveUID || initial.RealUID != initial.SavedUID || ctx.Err() != nil {
		return nil, errIdentityOwner
	}
	s := &identityOwnerState{role: role, initial: initial, hook: hook, boundControl: true, storageRequested: storageRequested, databaseRequested: databaseRequested}
	s.lifetime, err = newIdentityLifetime(ctx, s.releaseCustody)
	if err != nil {
		return nil, errIdentityOwner
	}
	work, err := s.lifetime.begin()
	if err != nil {
		return nil, ownerResult(s.lifetime.close())
	}
	failure := s.constructControl(work, path)
	if errors.Is(failure, errIdentitySourceRelease) || errors.Is(failure, errIdentityLifetimeShutdown) || identityShutdownPending() {
		failure = errIdentityLifetimeShutdown
	}
	s.barrier("before-finish")
	if err = s.lifetime.finish(failure); err != nil {
		if errors.Is(failure, errStorageBusy) && !errors.Is(err, errIdentityLifetimeShutdown) {
			return nil, errStorageBusy
		}
		if errors.Is(failure, databaseworker.ErrBusy) && !errors.Is(err, errIdentityLifetimeShutdown) {
			return nil, databaseworker.ErrBusy
		}
		return nil, ownerResult(err)
	}
	return &identityOwner{state: s}, nil
}

func (s *identityOwnerState) constructControl(ctx context.Context, path string) error {
	// Root the effect-free holder in shared lifetime state BEFORE its first
	// syscall, including all partial construction and original close outcomes.
	s.controls = newHeldControlSources()
	if s.controls == nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	s.barrier("before-control")
	if ctx.Err() != nil {
		return errIdentityOwner
	}
	config, err := s.controls.openConfig(path)
	if err != nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	s.barrier("after-control")
	values, err := config.Values()
	if err != nil {
		return errIdentityOwner
	}
	uid := values.Owners.WriterUID
	if s.role == identityMigrator {
		uid = values.Owners.MigratorUID
	}
	if s.initial.RealUID != uid || s.checkControl() != nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	// The original eighteen fixed helper observations now revalidate the held
	// control chain at every guard. No detached ReadConfig result is admitted.
	if err = s.construct(ctx, config); err != nil {
		return err
	}
	if s.storageRequested {
		// This distinct prefix stops BEFORE DB and key admission. The existing
		// isolated key component below is not a substitute for that ordering.
		if err = s.constructStorage(ctx, config); err != nil {
			return err
		}
		if s.databaseRequested {
			return s.constructDatabase(ctx, config)
		}
		return nil
	}
	if s.role == identityWriter {
		s.barrier("before-key")
		if ctx.Err() != nil || s.guard() != nil {
			return errIdentityOwner
		}
		if err = s.controls.openKey(values.Paths.KeyFile, values.Owners.WriterUID); err != nil {
			return err
		}
		s.barrier("after-key")
	}
	// A migrator never opens/reads the writer's key or obtains its material.
	return s.guard()
}

func (s *identityOwnerState) checkControl() error {
	if !s.boundControl {
		return nil // Existing isolated #106 owner remains its original boundary.
	}
	if s.controls == nil || s.controls.revalidate() != nil {
		return errIdentityOwner
	}
	return nil
}

func (s *identityOwnerState) releaseCustody() error {
	// DB unlock/connection cleanup, original child Wait and all pipes precede
	// identity/control/target release. Unknown cleanup retains every outer FD.
	if s.database != nil {
		if s.database.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.database = nil
	}
	// The lifetime has already joined the original operation/helper. Uncertain
	// identity-source release retains control/key custody rather than dropping
	// those descriptors ahead of still-owned resources.
	if s.sources != nil && s.sources.Close() != nil {
		return errIdentityLifetimeShutdown
	}
	if s.controls != nil {
		if s.controls.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.controls = nil
	}
	// The environment file lock is last. Any earlier uncertain release keeps
	// the entire storage holder rooted, including its original locked FD.
	if s.storage != nil {
		if s.storage.close() != nil {
			return errIdentityLifetimeShutdown
		}
		s.storage = nil
	}
	return nil
}
