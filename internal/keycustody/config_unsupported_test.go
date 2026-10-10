// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import "testing"

func TestUnsupportedConfigCustody(t *testing.T) {
	for _, path := range []string{"", "/config-v1.json", "/synthetic/control/config-v1.json"} {
		if c, err := ReadConfig(path); c != nil || err != ErrConfigUnsupported {
			t.Fatal("unsupported config custody has a fallback")
		}
	}
}
