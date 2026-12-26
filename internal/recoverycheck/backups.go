// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// StageWithBackups requires at least one detached image per declared key.
// Group single-use iterators by the key expected from independent inventory.
// Readability does not authenticate that inventory or authorize startup.
func StageWithBackups(source *statecontrol.StateIterator, current KeySet, addition *secretformat.KeyRing,
	required []secretformat.ID, images map[secretformat.ID][]*statecontrol.StateIterator) (*KeyStage, error) {
	stage, err := StageKeys(source, current, addition, required)
	if err != nil || len(images) != len(required) {
		return nil, statecontrol.ErrRejected
	}
	seen := make(map[secretformat.ID]bool, len(required))
	for _, id := range required {
		if seen[id] || len(images[id]) == 0 {
			return nil, statecontrol.ErrRejected
		}
		seen[id] = true
		for _, it := range images[id] {
			backup, err := read(it)
			if err != nil || backup.Control.Binding != stage.source.Control.Binding ||
				backup.Control.ActiveKey.ID != id || !backupReadable(current.Ring, backup) {
				return nil, statecontrol.ErrRejected
			}
		}
	}
	return stage, nil
}

// Use only the pre-addition ring. Historical endpoint keys must open even
// when their certificates have expired and restore will replace them.
func backupReadable(ring *secretformat.KeyRing, backup *snapshot) bool {
	for _, k := range backup.Credentials {
		if _, err := ring.OpenSigning(k.Secret.Bytes, k.Secret.Context); err != nil {
			return false
		}
	}
	_, _, _, ok := openEndpoint(ring, backup)
	return ok
}
