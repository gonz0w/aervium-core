// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import "slices"

type installedIdentity struct {
	name     string
	uid, gid int64
	groups   [3]int64
	count    int
}
type installedFile struct {
	path, kind, sha                                    string
	device, inode, uid, gid, mode, flags, bytes, links int64
}
type installedSeed struct {
	digest, bundle, preparation, inventory, profile string
	files                                           [9]installedFile
	identities                                      [4]installedIdentity
	operator, socket                                int64
}

func (installedSeed) String() string         { return "[installed seed comparison redacted]" }
func (v installedSeed) GoString() string     { return v.String() }
func (installedFile) String() string         { return "[installed file comparison redacted]" }
func (v installedFile) GoString() string     { return v.String() }
func (installedIdentity) String() string     { return "[installed identity comparison redacted]" }
func (v installedIdentity) GoString() string { return v.String() }

var installedFileNames = [...]string{"hba", "ident", "postgres_config", "pgdata", "passwd", "group", "nsswitch", "pwd_db", "getent"}
var installedFilePaths = [...]string{
	installedPGData + "/pg_hba.conf", installedPGData + "/pg_ident.conf", installedPGData + "/postgresql.conf", installedPGData,
	"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/pwd.db", "/usr/bin/getent",
}
var installedIdentityNames = [...]string{"controller", "runtime", "migrator", "postgres"}
var installedOSNames = [...]string{"root", "aervium", "aervium_migrate", "postgres"}

func installedGroups(v any) ([3]int64, int, bool) {
	var groups [3]int64
	a, ok := v.([]any)
	if !ok || len(a) < 1 || len(a) > len(groups) {
		return groups, 0, false
	}
	var prior int64
	for i, n := range a {
		g, valid := installedInt(n, 0, 2147483647)
		if !valid || i > 0 && g <= prior {
			return [3]int64{}, 0, false
		}
		groups[i] = g
		prior = g
	}
	return groups, len(a), true
}

// A directory/socket has no file size/link/content fields. In particular,
// accepting metadata for pwd.db never requests reading its content.
func installedFileRow(m map[string]any) (installedFile, bool) {
	r := installedFile{path: installedText(m["path"]), kind: installedText(m["kind"])}
	keys := []string{"path", "kind", "device", "inode", "uid", "gid", "mode", "flags"}
	switch r.kind {
	case "content":
		keys = append(keys, "bytes", "links", "sha256")
	case "metadata":
		keys = append(keys, "bytes", "links")
	case "directory", "socket":
	default:
		return installedFile{}, false
	}
	if !installedKeys(m, keys...) {
		return installedFile{}, false
	}
	var ok bool
	for _, f := range []struct {
		key      string
		dst      *int64
		min, max int64
	}{
		{"device", &r.device, 0, 9223372036854775807}, {"inode", &r.inode, 1, 9223372036854775807},
		{"uid", &r.uid, 0, 2147483647}, {"gid", &r.gid, 0, 2147483647}, {"mode", &r.mode, 0, 0777}, {"flags", &r.flags, 0, 0},
	} {
		*f.dst, ok = installedInt(m[f.key], f.min, f.max)
		if !ok {
			return installedFile{}, false
		}
	}
	if r.kind == "content" || r.kind == "metadata" {
		r.bytes, ok = installedInt(m["bytes"], 1, 33554432)
		if !ok || !installedEquals(m["links"], 1) {
			return installedFile{}, false
		}
		r.links = 1
	}
	if r.kind == "content" {
		r.sha = installedText(m["sha256"])
		if !fixedHex(r.sha, 64) {
			return installedFile{}, false
		}
	}
	return r, true
}

func parseInstalledSeed(b []byte, pin string, bundle installedBundle) (installedSeed, error) {
	m, e := installedObject(b, installedSeedLimits)
	if e != nil || !installedPinned(b, pin) || !fixedHex(bundle.digest, 64) || !installedKeys(m, "format", "version", "launch_manifest_sha256", "preparation_receipt_sha256", "source_inventory_sha256", "database", "files", "identities", "groups", "native_profile_sha256") || installedText(m["format"]) != "aervium-catalog-seed" || !installedEquals(m["version"], 1) || !installedHashes(m, "launch_manifest_sha256", "preparation_receipt_sha256", "source_inventory_sha256", "native_profile_sha256") || installedText(m["launch_manifest_sha256"]) != bundle.digest || installedText(m["source_inventory_sha256"]) != bundle.inventory {
		return installedSeed{}, errInstalled
	}
	db := installedMap(m["database"])
	if !installedKeys(db, "name", "port", "socket_path", "pgdata") || installedText(db["name"]) != "aervium_fixture" || !installedEquals(db["port"], 55434) || installedText(db["socket_path"]) != installedSocket || installedText(db["pgdata"]) != installedPGData {
		return installedSeed{}, errInstalled
	}
	r := installedSeed{digest: pin, bundle: bundle.digest, preparation: installedText(m["preparation_receipt_sha256"]), inventory: bundle.inventory, profile: installedText(m["native_profile_sha256"])}
	g := installedMap(m["groups"])
	var ok bool
	r.operator, ok = installedInt(g["operator"], 1, 2147483647)
	if !ok {
		return installedSeed{}, errInstalled
	}
	r.socket, ok = installedInt(g["socket"], 1, 2147483647)
	if !ok || r.operator == r.socket || !installedKeys(g, "operator", "socket") {
		return installedSeed{}, errInstalled
	}
	ids := installedMap(m["identities"])
	if !installedKeys(ids, installedIdentityNames[:]...) {
		return installedSeed{}, errInstalled
	}
	for i, key := range installedIdentityNames {
		row := installedMap(ids[key])
		a := &r.identities[i]
		a.name = installedText(row["name"])
		a.uid, ok = installedInt(row["uid"], 0, 2147483647)
		if !ok {
			return installedSeed{}, errInstalled
		}
		a.gid, ok = installedInt(row["gid"], 0, 2147483647)
		if !ok {
			return installedSeed{}, errInstalled
		}
		a.groups, a.count, ok = installedGroups(row["groups"])
		if !ok || !installedKeys(row, "name", "uid", "gid", "groups") || a.name != installedOSNames[i] {
			return installedSeed{}, errInstalled
		}
		if i == 0 {
			if a.uid != 0 || a.gid != 0 || a.count != 1 || a.groups[0] != 0 {
				return installedSeed{}, errInstalled
			}
			continue
		}
		if a.uid == 0 || a.gid == 0 || a.gid == r.operator || a.gid == r.socket {
			return installedSeed{}, errInstalled
		}
		for j := 1; j < i; j++ {
			if a.uid == r.identities[j].uid || a.gid == r.identities[j].gid {
				return installedSeed{}, errInstalled
			}
		}
		want := [3]int64{a.gid, r.socket, r.operator}
		count := 3
		if i == 3 {
			count = 2
		}
		slices.Sort(want[:count])
		if a.count != count || !slices.Equal(a.groups[:a.count], want[:count]) {
			return installedSeed{}, errInstalled
		}
	}
	f := installedMap(m["files"])
	if !installedKeys(f, installedFileNames[:]...) {
		return installedSeed{}, errInstalled
	}
	for i, name := range installedFileNames {
		row, ok := installedFileRow(installedMap(f[name]))
		if !ok || row.path != installedFilePaths[i] {
			return installedSeed{}, errInstalled
		}
		uid, gid, mode, cap := int64(0), int64(0), int64(0644), int64(1048576)
		kind := "content"
		if i < 4 {
			uid, gid, mode, cap = r.identities[3].uid, r.identities[3].gid, 0600, 65536
		}
		if i == 3 {
			kind, mode = "directory", 0700
		}
		if i == 7 {
			kind, cap = "metadata", 8388608
		}
		if i == 8 {
			mode, cap = 0555, 8388608
		}
		if row.kind != kind || row.uid != uid || row.gid != gid || row.mode != mode || row.bytes > cap {
			return installedSeed{}, errInstalled
		}
		for j := 0; j < i; j++ {
			if row.device == r.files[j].device && row.inode == r.files[j].inode {
				return installedSeed{}, errInstalled
			}
		}
		r.files[i] = row
	}
	return r, nil
}
