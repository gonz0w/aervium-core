// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"strings"
	"syscall"
	"unsafe"
)

// FreeBSD 15 moved getgroups to 595; Go's SYS_GETGROUPS=79 selects the
// COMPAT14 ABI (including the primary GID). Qualify this native ABI against
// installed headers rather than relying on the legacy compatibility option.
const nativeGetgroups = 595

// CaptureCredentials reads the current process on FreeBSD 15.1/amd64. It
// returns detached, redacted metadata only: root/taint/mismatch observations
// are captured faithfully and must be rejected by the separate role policy.
// It neither opens inventories nor authorizes startup or a later operation.
func CaptureCredentials() (Credentials, error) {
	release, err := syscall.Sysctl("kern.osrelease")
	if err != nil || !(release == "15.1-RELEASE" || strings.HasPrefix(release, "15.1-RELEASE-p")) {
		return Credentials{}, ErrCaptureUnsupported
	}
	return captureStable(observeCredentials)
}

func observeCredentials() (Credentials, error) {
	var c Credentials
	// Fixed uint32 UID/GID outputs match the qualified FreeBSD kernel ABI;
	// pointers are passed directly to synchronous Syscall and never retained.
	// #nosec G103 -- bounded kernel credential output pointers, not arbitrary memory.
	_, _, errno := syscall.Syscall(syscall.SYS_GETRESUID, uintptr(unsafe.Pointer(&c.RealUID)), uintptr(unsafe.Pointer(&c.EffectiveUID)), uintptr(unsafe.Pointer(&c.SavedUID)))
	if errno != 0 {
		return Credentials{}, ErrCapture
	}
	// #nosec G103 -- three fixed uint32 GID output pointers, synchronous kernel copyout.
	_, _, errno = syscall.Syscall(syscall.SYS_GETRESGID, uintptr(unsafe.Pointer(&c.RealGID)), uintptr(unsafe.Pointer(&c.EffectiveGID)), uintptr(unsafe.Pointer(&c.SavedGID)))
	if errno != 0 {
		return Credentials{}, ErrCapture
	}
	// A single bounded call avoids count/read allocation races and retries.
	// EINVAL on excessive membership rejects; no truncation is accepted.
	var groups [MaxLines]uint32
	// #nosec G103 -- fixed 4096-entry uint32 kernel output array; count checked before slicing.
	n, _, errno := syscall.Syscall(nativeGetgroups, MaxLines, uintptr(unsafe.Pointer(&groups[0])), 0)
	if errno != 0 || n > MaxLines {
		return Credentials{}, ErrCapture
	}
	c.Groups = append([]uint32(nil), groups[:n]...)
	tainted, _, errno := syscall.Syscall(syscall.SYS_ISSETUGID, 0, 0, 0)
	if errno != 0 || tainted > 1 {
		return Credentials{}, ErrCapture
	}
	c.Tainted = tainted != 0
	return c, nil
}
