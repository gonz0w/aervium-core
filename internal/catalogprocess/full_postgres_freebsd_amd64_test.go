// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"os"
	"testing"
)

// No native callback or descriptor operation: an original child that has not
// retired must make close terminal before any filesystem/handle work. The
// detached zero state below never starts, signals or observes a process.
func TestNativeFullPGPureStickyClose(t *testing.T) {
	p := &nativeFullPG{server: &rootProcess{state: &rootProcessState{process: &os.Process{Pid: 1234}}}}
	if p.close() != errCleanup || !p.uncertain || p.closed || p.closeErr != errCleanup {
		t.Fatal("unretired original owner did not latch cleanup failure")
	}
	p.server = nil // Later absence cannot revive the uncertain original owner.
	if p.close() != errCleanup || p.closed {
		t.Fatal("uncertain close became successful")
	}
}
