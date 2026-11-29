// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import "path"

func fullPGMode(p string, mode int64) bool {
	if p == "/usr/local/bin/postgres" {
		return mode == 0555 || mode == 0755
	}
	return mode == 0444 || mode == 0555 || mode == 0644 || mode == 0755
}
func fullPGAliasTarget(canonical, observed string) bool {
	return observed == canonical || observed == path.Base(canonical)
}

func fullPGCredentials(pg installedIdentity) (uint32, uint32, []uint32, bool) {
	uid, ok := installedPositiveID(pg.uid)
	gid, valid := installedPositiveID(pg.gid)
	if !ok || !valid || pg.name != "postgres" || pg.count != 2 {
		return 0, 0, nil, false
	}
	groups := make([]uint32, pg.count)
	found := false
	for i, g := range pg.groups[:pg.count] {
		value, valid := installedPositiveID(g)
		if !valid || i > 0 && g <= pg.groups[i-1] {
			return 0, 0, nil, false
		}
		groups[i] = value
		if value == gid {
			found = true
		}
	}
	if !found {
		return 0, 0, nil, false
	}
	return uid, gid, groups, true
}
