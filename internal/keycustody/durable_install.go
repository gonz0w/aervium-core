// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/installerbinding"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"os"
	"time"
)

type installOutcomeError struct {
	commit   statecontrol.CommitState
	recovery bool
}

func (*installOutcomeError) Error() string { return "schema installation failed" }

var errInstallRecovery error = &installOutcomeError{statecontrol.CommitUnknown, true}
var errInstallRejected error = &installOutcomeError{statecontrol.NoCommitAttempt, false}
var errInstallRolledBack error = &installOutcomeError{statecontrol.RolledBack, false}

func installRecovery(commit statecontrol.CommitState) error {
	return &installOutcomeError{commit, true}
}
func newSchemaInstallPrefix(ctx context.Context, path string) (*installerDatabasePrefix, error) {
	return admitInstallerDatabase(ctx, path, os.Environ(), installerStorageOps{root: localidentity.CaptureCredentials, controls: newHeldControlSources, storage: newHeldStorageSources, identity: newHeldInstallerIdentity, native: func(c *durableconfig.Config) heldInstallerNative { return installerbinding.NewNativeSources(c) }, worker: newHeldSchemaInstallWorker})
}

// The distinct explicit command creates no state/key/profile/listener. Missing
// native admission refuses before config, root helpers, workers or databases.
func installInstalled(ctx context.Context, path string) error {
	if !databaseworker.DurableActivationAvailable() || ctx == nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	work, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	prefix, e := newSchemaInstallPrefix(work, path)
	if e != nil {
		return e
	}
	owner := prefix.local.state
	db, ok := owner.database.(*databaseProcess)
	if !ok || !db.schemaInstall {
		if prefix.close() != nil {
			return errInstallRecovery
		}
		return errIdentityOwner
	}
	original, e := owner.lifetime.begin()
	if e != nil {
		if prefix.close() != nil {
			return errInstallRecovery
		}
		return e
	}
	result, failure := db.install(original)
	if errors.Is(failure, errIdentityLifetimeShutdown) {
		_ = owner.lifetime.finish(errIdentityLifetimeShutdown)
		return installRecovery(result.Commit)
	}
	// Known rejection/rollback keeps the original lease live for positive ordered
	// DB/native/control/file-lock cleanup; no failure may cancel it prematurely.
	if owner.lifetime.finish(nil) != nil || prefix.close() != nil {
		return installRecovery(result.Commit)
	}
	if !privateLive(work) {
		return installRecovery(result.Commit)
	}
	if failure != nil {
		if result.Commit == statecontrol.RolledBack {
			return errInstallRolledBack
		}
		return errInstallRejected
	}
	return nil
}

func installCommandFailure(err error) ([]byte, int) {
	var detail *installOutcomeError
	if !errors.As(err, &detail) {
		detail = &installOutcomeError{statecontrol.CommitUnknown, true}
	}
	state, commit, cleanup, status := "rejected", "not_attempted", "confirmed", 2
	switch detail.commit {
	case statecontrol.RolledBack:
		state, commit = "rolled_back", "rolled_back"
	case statecontrol.Committed:
		commit = "committed"
	case statecontrol.CommitUnknown:
		commit = "unknown"
	}
	if detail.recovery {
		state, cleanup, status = "recovery_required", "unknown", 3
	}
	b, _ := json.Marshal(struct {
		Format  string `json:"format"`
		Version int    `json:"version"`
		Action  string `json:"action"`
		State   string `json:"state"`
		Commit  string `json:"commit"`
		Cleanup string `json:"cleanup"`
	}{"aervium-operator-error", 1, "install", state, commit, cleanup})
	return append(b, '\n'), status
}
