// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// Actual self only, fixed storage, one call. This is an observation primitive,
// not an installed entry/FD whitelist or authority over returned FD numbers.
func captureNativeFDTable(ctx context.Context) (fdTable, error) {
	if !inheritedPacketContext(ctx) {
		return fdTable{}, errInstalled
	}
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return fdTable{}, errInstalled
	}
	pid := os.Getpid()
	if pid < 1 || pid > 2147483647 {
		return fdTable{}, errInstalled
	}
	self := int32(pid)
	return captureFDTable(ctx, func(b []byte) (int, error) {
		mib := [4]int32{1, 14, 33, self} // CTL_KERN,KERN_PROC,KERN_PROC_FILEDESC,self.
		n := uintptr(len(b))
		// #nosec G103 -- fixed int32 MIB, 98304-byte output and size_t in one synchronous self-only FreeBSD/amd64 sysctl; no sizing query, arbitrary PID or retained pointer. See M2-native-fd-measurement.md.
		_, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 4, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, 0)
		if e != 0 || n > uintptr(len(b)) || os.Getpid() != pid {
			return 0, errInstalled
		}
		return int(n), nil
	})
}
