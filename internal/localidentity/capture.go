// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"errors"
	"slices"
)

var ErrCapture = errors.New("kernel credential capture rejected")
var ErrCaptureUnsupported = errors.New("kernel credential capture unsupported")

// captureStable compares two bounded immediate observations without retries.
// This cannot establish an atomic snapshot or retained process authority.
func captureStable(observe func() (Credentials, error)) (Credentials, error) {
	before, err := observe()
	if err != nil {
		return Credentials{}, ErrCapture
	}
	before, ok := canonicalCredentials(before)
	if !ok {
		return Credentials{}, ErrCapture
	}
	after, err := observe()
	if err != nil {
		return Credentials{}, ErrCapture
	}
	after, ok = canonicalCredentials(after)
	if !ok || before.RealUID != after.RealUID || before.EffectiveUID != after.EffectiveUID || before.SavedUID != after.SavedUID || before.RealGID != after.RealGID || before.EffectiveGID != after.EffectiveGID || before.SavedGID != after.SavedGID || before.Tainted != after.Tainted || !slices.Equal(before.Groups, after.Groups) {
		return Credentials{}, ErrCapture
	}
	return after, nil
}

func canonicalCredentials(c Credentials) (Credentials, bool) {
	for _, id := range []uint32{c.RealUID, c.EffectiveUID, c.SavedUID, c.RealGID, c.EffectiveGID, c.SavedGID} {
		if id > maxID {
			return Credentials{}, false
		}
	}
	if len(c.Groups) > MaxLines {
		return Credentials{}, false
	}
	// Include the effective primary group; duplicate/order differences convey no
	// extra authority. Own the result so supplied/native buffers cannot alias it.
	groups := make([]uint32, 1, len(c.Groups)+1)
	groups[0] = c.EffectiveGID
	for _, id := range c.Groups {
		if id > maxID {
			return Credentials{}, false
		}
		groups = append(groups, id)
	}
	slices.Sort(groups)
	c.Groups = slices.Compact(groups)
	return c, true
}
