// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
)

// RunDurableCommand is the fixed installed source entry, not an activation
// switch. Null native acceptance refuses BEFORE any config/key/helper/DB access.
// Only the original provision producer may return a profile path after cleanup.
func RunDurableCommand(ctx context.Context, args []string) ([]byte, error) {
	if !commandShape(args) {
		return nil, operatorprotocol.ErrProtocol
	}
	if !databaseworker.DurableActivationAvailable() || ctx == nil || ctx.Err() != nil {
		return nil, errIdentityOwner
	}
	switch args[0] {
	case "install":
		if e := installInstalled(ctx, args[2]); e != nil {
			return nil, e
		}
		return commandResult("install", "installed", "")
	case "provision":
		path, e := provisionInstalled(ctx, args[2])
		if e != nil {
			return nil, e
		}
		return commandResult("provision", "provisioned", path)
	case "start":
		if e := startInstalled(ctx, args[2]); e != nil {
			return nil, e
		}
		return commandResult("start", "stopped", "")
	case "status":
		if e := statusInstalled(ctx, args[2]); e != nil {
			return nil, e
		}
		return commandResult("status", "compatible", "")
	}
	return nil, operatorprotocol.ErrProtocol
}
func commandShape(args []string) bool {
	if len(args) != 3 || args[1] != "--config" || len(args[2]) < 2 || len(args[2]) > 1023 || !filepath.IsAbs(args[2]) || filepath.Clean(args[2]) != args[2] {
		return false
	}
	if args[0] != "install" && args[0] != "provision" && args[0] != "start" && args[0] != "status" {
		return false
	}
	for _, b := range []byte(args[2]) {
		if b < 33 || b > 126 {
			return false
		}
	}
	return !strings.Contains(args[2], "\\")
}
func commandResult(action, state, path string) ([]byte, error) {
	v := struct {
		Format      string `json:"format"`
		Version     int    `json:"version"`
		Action      string `json:"action"`
		State       string `json:"state"`
		ProfilePath string `json:"profile_path,omitempty"`
	}{"aervium-operator-result", 1, action, state, path}
	b, e := json.Marshal(v)
	if e != nil || len(b)+1 > operatorprotocol.MaxResultBytes {
		return nil, errIdentityOwner
	}
	return append(b, '\n'), nil
}

// Diagnostics are fixed redacted categories. Unknown source/cleanup outcomes
// never print filesystem/database errors or imply a successful operation.
func DurableCommandFailure(err error) ([]byte, int) {
	var installFailure *installOutcomeError
	if errors.As(err, &installFailure) {
		return installCommandFailure(err)
	}
	f := operatorprotocol.Unavailable
	if errors.Is(err, operatorprotocol.ErrProtocol) {
		f = operatorprotocol.InvalidInput
	} else if errors.Is(err, errStorageBusy) || errors.Is(err, databaseworker.ErrBusy) {
		f = operatorprotocol.Busy
	} else if errors.Is(err, errIdentityLifetimeShutdown) || errors.Is(err, errProvisionRecovery) {
		f = operatorprotocol.RecoveryRequired
	}
	b, n, _ := operatorprotocol.EncodeFailure(f)
	return b, n
}
