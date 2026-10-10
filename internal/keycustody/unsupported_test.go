// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import "testing"

func TestUnsupportedCustodyHasNoPathRead(t *testing.T) {
	for _, path := range []string{"/nonexistent", "", t.TempDir()} {
		if ring, err := ReadKeyFile(path, 0); ring != nil || err != ErrUnsupported {
			t.Fatal("unsupported platform admitted custody")
		}
	}
}
