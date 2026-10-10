// SPDX-License-Identifier: BSD-3-Clause
// Package keycustody supplies isolated read-only key/control file checks. Its result
// does not admit target separation, ownership locks or durable runtime startup.
package keycustody

import (
	"errors"
	"strings"
)

var ErrAdmission = errors.New("wrapping-key file admission rejected")
var ErrUnsupported = errors.New("wrapping-key file custody unsupported")
var ErrConfigAdmission = errors.New("configuration file admission rejected")
var ErrConfigUnsupported = errors.New("configuration file custody unsupported")

// FreeBSD PATH_MAX includes the final NUL; component names have NAME_MAX 255.
func components(path string) ([]string, bool) {
	if len(path) < 2 || len(path) >= 1024 || path[0] != '/' || strings.ContainsRune(path, 0) {
		return nil, false
	}
	parts := strings.Split(path[1:], "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || len(part) > 255 {
			return nil, false
		}
	}
	return parts, true
}
