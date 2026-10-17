// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import "strings"

// These are detached expected comparison values. In particular a PID/lease
// string is not an owned process/socket, and no parsed PID is ever signalled.
type installedServer struct {
	pid, uid, gid int64
	groups        [3]int64
	count         int
	lease, exe    string
}
type installedSocketRecord struct {
	path, lease                   string
	device, inode, uid, gid, mode int64
}
type installedTarget struct {
	digest, fixture, bundle, seed, custody, profile string
	server                                          installedServer
	socket                                          installedSocketRecord
}

func (installedTarget) String() string           { return "[installed target comparison redacted]" }
func (v installedTarget) GoString() string       { return v.String() }
func (installedServer) String() string           { return "[installed server comparison redacted]" }
func (v installedServer) GoString() string       { return v.String() }
func (installedSocketRecord) String() string     { return "[installed socket comparison redacted]" }
func (v installedSocketRecord) GoString() string { return v.String() }

func parseInstalledTarget(b []byte, want installedTarget, bundle installedBundle, seed installedSeed) (installedTarget, error) {
	r, e := observeInstalledTarget(b, bundle, seed)
	if e != nil || !fixedHex(want.fixture, 32) || !installedPinned(b, want.digest) || r != want {
		return installedTarget{}, errInstalled
	}
	return r, nil
}

// Syntax/linkage only. A child's observed target remains provisional until its
// inherited authenticated parent admits that exact digest and fixture. This
// never supplies root's independent server/socket/process expectations.
func observeInstalledTarget(b []byte, bundle installedBundle, seed installedSeed) (installedTarget, error) {
	m, e := installedObject(b, installedTargetLimits)
	if e != nil || !fixedHex(bundle.digest, 64) || !fixedHex(seed.digest, 64) || seed.bundle != bundle.digest || !installedKeys(m, "format", "version", "fixture_id", "launch_manifest_sha256", "seed_sha256", "server", "socket", "source_custody_sha256", "native_profile_sha256") || installedText(m["format"]) != "aervium-catalog-target" || !installedEquals(m["version"], 1) || !installedHashes(m, "launch_manifest_sha256", "seed_sha256", "source_custody_sha256", "native_profile_sha256") {
		return installedTarget{}, errInstalled
	}
	r := installedTarget{digest: installedHash(b), fixture: installedText(m["fixture_id"]), bundle: installedText(m["launch_manifest_sha256"]), seed: installedText(m["seed_sha256"]), custody: installedText(m["source_custody_sha256"]), profile: installedText(m["native_profile_sha256"])}
	if !fixedHex(r.fixture, 32) || r.bundle != bundle.digest || r.seed != seed.digest || r.profile != seed.profile {
		return installedTarget{}, errInstalled
	}
	server := installedMap(m["server"])
	if !installedKeys(server, "pid", "lease_id", "uid", "gid", "groups", "exe_sha256") || !fixedHex(installedText(server["lease_id"]), 32) || !installedHashes(server, "exe_sha256") {
		return installedTarget{}, errInstalled
	}
	var ok bool
	r.server.pid, ok = installedInt(server["pid"], 1, 2147483647)
	if !ok {
		return installedTarget{}, errInstalled
	}
	r.server.uid, ok = installedInt(server["uid"], 1, 2147483647)
	if !ok {
		return installedTarget{}, errInstalled
	}
	r.server.gid, ok = installedInt(server["gid"], 1, 2147483647)
	if !ok {
		return installedTarget{}, errInstalled
	}
	r.server.groups, r.server.count, ok = installedGroups(server["groups"])
	pg := seed.identities[3]
	if !ok || r.server.uid != pg.uid || r.server.gid != pg.gid || r.server.count != pg.count || r.server.groups != pg.groups {
		return installedTarget{}, errInstalled
	}
	r.server.lease, r.server.exe = installedText(server["lease_id"]), installedText(server["exe_sha256"])
	socket := installedMap(m["socket"])
	if !installedKeys(socket, "path", "lease_id", "device", "inode", "uid", "gid", "mode") || installedText(socket["path"]) != installedSocket || !fixedHex(installedText(socket["lease_id"]), 32) {
		return installedTarget{}, errInstalled
	}
	r.socket.path, r.socket.lease = installedSocket, installedText(socket["lease_id"])
	for _, f := range []struct {
		key      string
		dst      *int64
		min, max int64
	}{
		{"device", &r.socket.device, 0, 9223372036854775807}, {"inode", &r.socket.inode, 1, 9223372036854775807},
		{"uid", &r.socket.uid, pg.uid, pg.uid}, {"gid", &r.socket.gid, seed.socket, seed.socket}, {"mode", &r.socket.mode, 0770, 0770},
	} {
		*f.dst, ok = installedInt(socket[f.key], f.min, f.max)
		if !ok {
			return installedTarget{}, errInstalled
		}
	}
	return r, nil
}

// Custody material requires independently supplied exact records in addition
// to its digest. This checks byte/record/path continuity only; actual descriptor,
// ACL, kernel, source contents and complete required record inventory remain
// obligations of the future concrete native owner. An incomplete supplied
// inventory cannot gain native authority by matching this comparison.
func parseInstalledCustody(b []byte, pin string, want []installedFile) ([]installedFile, error) {
	m, e := installedObject(b, installedCustodyLimits)
	if e != nil || !installedPinned(b, pin) || !installedKeys(m, "format", "version", "records") || installedText(m["format"]) != "aervium-catalog-custody" || !installedEquals(m["version"], 1) || len(want) == 0 || len(want) > 64 {
		return nil, errInstalled
	}
	a, ok := m["records"].([]any)
	if !ok || len(a) != len(want) {
		return nil, errInstalled
	}
	out := make([]installedFile, len(a)) // all byte/structure caps already passed
	for i, v := range a {
		row, valid := installedFileRow(installedMap(v))
		if !valid || !installedCustodyPath(row.path, row.kind) || i > 0 && row.path <= out[i-1].path || row != want[i] {
			return nil, errInstalled
		}
		if row.path == "/etc/pwd.db" && (row.bytes > 8388608 || row.uid != 0 || row.gid != 0 || row.mode != 0644) {
			return nil, errInstalled
		}
		out[i] = row
	}
	return out, nil
}

func installedCustodyPath(p, kind string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	for i, path := range installedFilePaths {
		if p == path {
			want := "content"
			if i == 3 {
				want = "directory"
			}
			if i == 7 {
				want = "metadata"
			}
			return kind == want
		}
	}
	if p == installedSocket {
		return kind == "socket"
	}
	if p == "/usr/local/share/aervium-schema-role/launch-v1.json" || p == "/usr/local/share/aervium-schema-role/seed-v1.json" {
		return kind == "content"
	}
	for _, path := range installedToolPaths {
		if p == path {
			return kind == "content"
		}
	}
	if kind != "directory" {
		return false
	}
	if p == "/" || p == "/var/run/aervium-schema-role" {
		return true
	}
	// Match complete ancestor components only; no path cleaning/alias acceptance.
	paths := []string{installedSocket, "/usr/local/share/aervium-schema-role/seed-v1.json"}
	paths = append(paths, installedFilePaths[:]...)
	paths = append(paths, installedToolPaths[:]...)
	for _, path := range paths {
		if strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}
