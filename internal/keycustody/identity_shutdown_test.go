// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"testing"
)

// Disposable fixture cleanup only, after all synthetic children have drained.
// No product reset API exists and native runtime may not resume after shutdown.
func forgetIdentityShutdownFixture(state any) {
	identityShutdownRoots.Lock()
	defer identityShutdownRoots.Unlock()
	delete(identityShutdownRoots.held, state)
}

func TestIdentityShutdownRoots(t *testing.T) {
	for _, failedRelease := range []bool{false, true} {
		l := fixtureLifetime(t, context.Background(), func() error {
			if failedRelease {
				return errIdentityOwner
			}
			return nil
		})
		beginLifetime(t, l)
		failure := errHelperShutdown
		if failedRelease {
			failure = nil
		}
		_ = l.finish(failure)
		if l.close() != errIdentityLifetimeShutdown {
			t.Fatal("uncertain lifetime admitted cleanup")
		}
		identityShutdownRoots.Lock()
		_, held := identityShutdownRoots.held[l.state]
		identityShutdownRoots.Unlock()
		if !held || !identityShutdownPending() {
			t.Fatal("terminal lifetime lost its process root")
		}
		if o, err := newWriterIdentityOwner(context.Background(), fixtureOwnerConfig(t)); o != nil || err != errIdentityLifetimeShutdown {
			t.Fatal("process shutdown permitted fresh native admission")
		}
		forgetIdentityShutdownFixture(l.state)
	}
}
