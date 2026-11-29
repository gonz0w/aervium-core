// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Source-reviewed fixed kern.proc.pathname ABI. Only actual self and getppid
// are queried; no message/argv PID lookup, process reconstruction or signaling.
// Kernel pathname visibility can refuse; there is no readlink/argv fallback.
func childKernelPath(pid int64) (string, error) {
	if pid < 1 || pid > 2147483647 {
		return "", errInstalled
	}
	mib := [4]int32{1, 14, 12, int32(pid)} // CTL_KERN,KERN_PROC,KERN_PROC_PATHNAME
	var b [257]byte
	n := uintptr(len(b))
	// #nosec G103 -- fixed int32 MIB and bounded byte/size_t outputs in a synchronous FreeBSD/amd64 sysctl; no retained pointer or arbitrary address.
	_, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 4, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, 0)
	if e != 0 || n < 2 || n > uintptr(len(b)) || b[n-1] != 0 || bytes.IndexByte(b[:n-1], 0) >= 0 {
		return "", errInstalled
	}
	return string(b[:n-1]), nil
}
func observeNativeChild(ctx context.Context) (childEntryObservation, error) {
	return observeNativeChildProfile(ctx, false)
}
func observeNativeChildProfile(ctx context.Context, full bool) (childEntryObservation, error) {
	paths := installedToolPaths
	if full {
		paths = fullInstalledToolPaths
	}
	var v childEntryObservation
	if !inheritedPacketContext(ctx) || len(os.Args) != 3 {
		return v, errInstalled
	}
	env := os.Environ()
	if len(env) != 3 {
		return v, errInstalled
	}
	for i := range v.argv {
		if len(os.Args[i]) > 128 || len(env[i]) > 128 {
			return childEntryObservation{}, errInstalled
		}
		v.argv[i] = os.Args[i]
		v.env[i] = env[i]
	}
	slices.Sort(v.env[:])
	// Reject ambient/PWD injection and alternate launch strings before Getwd or
	// executable-path observations. The original deadline's upper bound is
	// checked against the retained constructor wall by entry(), not a later
	// tightened operation context.
	if v.env != [3]string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"} || (v.argv[0] != paths[1] && v.argv[0] != paths[2]) || (v.argv[1] != "runtime" && v.argv[1] != "migrator") {
		return childEntryObservation{}, errInstalled
	}
	ns, parseErr := strconv.ParseInt(v.argv[2], 10, 64)
	if parseErr != nil || ns <= 0 || strconv.FormatInt(ns, 10) != v.argv[2] {
		return childEntryObservation{}, errInstalled
	}

	v.pid = int64(os.Getpid())
	v.parent = int64(os.Getppid())
	if v.pid < 1 || v.pid > 2147483647 || v.parent <= 1 || v.parent > 2147483647 || v.pid == v.parent {
		return childEntryObservation{}, errInstalled
	}
	var e error
	v.credentials, e = localidentity.CaptureCredentials()
	if e != nil {
		return childEntryObservation{}, errInstalled
	}
	v.cwd, e = os.Getwd()
	if e != nil {
		return childEntryObservation{}, errInstalled
	}
	v.self, e = childKernelPath(v.pid)
	if e != nil {
		return childEntryObservation{}, errInstalled
	}
	v.parentExe, e = childKernelPath(v.parent)
	if e != nil || !liveContext(ctx) || int64(os.Getppid()) != v.parent || int64(os.Getpid()) != v.pid {
		return childEntryObservation{}, errInstalled
	}
	return v, nil
}
func captureNativeChild(ctx context.Context) (childEntryObservation, error) {
	return captureChildStable(ctx, observeNativeChild)
}

func captureNativeFullChild(ctx context.Context) (childEntryObservation, error) {
	return captureChildStable(ctx, func(work context.Context) (childEntryObservation, error) {
		return observeNativeChildProfile(work, true)
	})
}
