// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

// Qualification stage4 requires matching independent primitive evidence before
// any PostgreSQL Start/opening. There is currently NO admitted installed entry
// profile. This is a literal absent expectation, not an observed hash promoted
// into authority. A separately reviewed measured profile must bind this exact
// candidate/entry/FD source before a future collection attempt can pass it.
type fullEntryPrimitive struct {
	digest       string
	controllerFD fdTable
}

func compiledFullEntryPrimitive() fullEntryPrimitive { return fullEntryPrimitive{} }
func (p fullEntryPrimitive) matches(digest string, actual fdTable) bool {
	if !fixedHex(p.digest, 64) || digest != p.digest || p.controllerFD.n < 1 || p.controllerFD.n > fdTableRows || p.controllerFD.n != actual.n {
		return false
	}
	for i, v := range p.controllerFD.rows[:p.controllerFD.n] {
		if actual.rows[i] != v {
			return false
		}
	}
	return true
}

// FullControllerMain is the fixed private fixture executable, not an operator
// install/start command. No path/hash/profile/config/identity override is exposed.
func FullControllerMain() int { return fullControllerMainNative() }
