// SPDX-License-Identifier: BSD-3-Clause
//go:build !race

package databaseworker

import "testing"

// Keep an additional real-time check of the full transcript at ordinary
// speed. The lease boundary tests run in both ordinary and race builds.
func TestCatalogInstalledPureSameSessionWallClock(t *testing.T) {
	checkCatalogSameSession(t, 0)
}
