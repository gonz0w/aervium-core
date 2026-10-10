// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package localidentity

// CaptureCredentials has no environment, registry or other-platform fallback.
func CaptureCredentials() (Credentials, error) {
	return Credentials{}, ErrCaptureUnsupported
}
