// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import "sync"

// A strong process-lifetime root prevents discarded unpublished owners or late
// child exits from releasing uncertain resources through garbage collection.
// There is no production reset/retry API. The surrounding runtime must stop.
var identityShutdownRoots = struct {
	sync.Mutex
	held map[any]struct{}
}{held: make(map[any]struct{})}

// Call only with private custody state pointers, never caller data.
func retainIdentityShutdown(state any) {
	identityShutdownRoots.Lock()
	defer identityShutdownRoots.Unlock()
	identityShutdownRoots.held[state] = struct{}{}
}

func identityShutdownPending() bool {
	identityShutdownRoots.Lock()
	defer identityShutdownRoots.Unlock()
	return len(identityShutdownRoots.held) != 0
}
