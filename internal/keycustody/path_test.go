// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"strings"
	"testing"
)

func TestComponentCleanPaths(t *testing.T) {
	for _, path := range []string{"/key", "/var/db/aervium/keys/ring", "/literal-~/ring", "/" + strings.Repeat("a", 255) + "/key", "/" + strings.Repeat("a/", 510) + "aa"} {
		parts, ok := components(path)
		if !ok || "/"+strings.Join(parts, "/") != path {
			t.Fatal("valid component path rejected or normalized")
		}
	}
	for _, path := range []string{"", "/", "relative", "~/ring", "//key", "/key/", "/a//key", "/./key", "/a/../key", "/a/./key", "/a\x00/key", "/" + strings.Repeat("a", 256), "/" + strings.Repeat("a/", 511) + "a"} {
		parts, ok := components(path)
		if ok || parts != nil {
			t.Fatal("unsafe/unbounded path admitted")
		}
	}
}
