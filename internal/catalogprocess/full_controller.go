// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"github.com/gonz0w/aervium-core/internal/installerbinding"
)

// Read one original authenticated host binding, not a bearer permission or a
// replacement for the separately owned same-lease host/SSH/native admission.
func readFullHostAdmission(ctx context.Context, input io.Reader, first time.Time) (installedAdmission, error) {
	d, ok := installedWindow(ctx, time.Second)
	if !ok {
		return installedAdmission{}, errInstalled
	}
	// Entry checks and descriptor capture consume the original input window.
	if first.Before(d) {
		d = first
	}
	var result installedAdmission
	e := installedReadFrames(ctx, input, d, 512, 1, func(b []byte, _ int) error {
		m, e := installedObject(b, installedAdmissionLimits)
		n, valid := installedInt(m["deadline_unix_ns"], 1, 9223372036854775807)
		if e != nil || !valid || !installedKeys(m, "kind", "version", "fixture_id", "launch_manifest_sha256", "seed_sha256", "deadline_unix_ns") || installedText(m["kind"]) != "fixture_admit" || !installedEquals(m["version"], 1) || !fixedHex(installedText(m["fixture_id"]), 32) || !installedHashes(m, "launch_manifest_sha256", "seed_sha256") {
			return errInstalled
		}
		outer, _ := ctx.Deadline()
		if n > outer.UnixNano() {
			return errInstalled
		}
		tight := outer.Add(time.Duration(n - outer.UnixNano()))
		if !time.Now().Before(tight) {
			return errInstalled
		}
		if tight.Before(d) {
			if pipe, ok := input.(interface{ SetReadDeadline(time.Time) error }); ok {
				if pipe.SetReadDeadline(tight) != nil {
					return errInstalled
				}
			}
		}
		result = installedAdmission{fixture: installedText(m["fixture_id"]), bundle: installedText(m["launch_manifest_sha256"]), seed: installedText(m["seed_sha256"]), deadline: n}
		return nil
	})
	if e != nil || !installedLive(ctx, d) || !time.Now().Before(time.Unix(0, result.deadline)) {
		return installedAdmission{}, errInstalled
	}
	return result, nil
}
func fullControllerMetadata(args, env []string, cwd, self string) bool {
	if len(args) != 1 || args[0] != fullInstalledToolPaths[0] || cwd != "/" || self != fullInstalledToolPaths[0] || len(env) != 3 {
		return false
	}
	values := slices.Clone(env)
	slices.Sort(values)
	return slices.Equal(values, []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"})
}

func fullCustodyRow(v installedFile) map[string]any {
	m := map[string]any{"path": v.path, "kind": v.kind, "device": v.device, "inode": v.inode, "uid": v.uid, "gid": v.gid, "mode": v.mode, "flags": v.flags}
	if v.kind == "content" || v.kind == "metadata" {
		m["bytes"] = v.bytes
		m["links"] = v.links
	}
	if v.kind == "content" {
		m["sha256"] = v.sha
	}
	return m
}

// Pure encoding of already-held native records. It confers no process/socket
// ownership; the concrete owner guards original handles before and after it.
func fullTargetBytes(bundle installedBundle, seed installedSeed, fixture, serverLease, socketLease string, process installerbinding.Process, socket installedSocketRecord, records []installedFile) ([]byte, installedTarget, error) {
	pg := seed.identities[3]
	if pg.count != 2 || !fixedHex(fixture, 32) || !fixedHex(serverLease, 32) || !fixedHex(socketLease, 32) || process.PID == 0 || process.Start == 0 || int64(process.UID) != pg.uid || int64(process.GID) != pg.gid || socket.path != installedSocket || socket.uid != pg.uid || socket.gid != seed.socket || socket.mode != 0770 || socket.inode < 1 || socket.device < 0 || len(records) == 0 || len(records) > 64 {
		return nil, installedTarget{}, errInstalled
	}
	inventory := fullPGInventory()
	if len(records) != len(inventory) {
		return nil, installedTarget{}, errInstalled
	}
	for _, v := range records {
		if inventory[v.path] != v.kind || !fullPGRecord(v, bundle, seed, socket) {
			return nil, installedTarget{}, errInstalled
		}
	}
	rows := slices.Clone(records)
	slices.SortFunc(rows, func(a, b installedFile) int { return strings.Compare(a.path, b.path) })
	material := make([]any, len(rows))
	for i, v := range rows {
		if i > 0 && v.path == rows[i-1].path {
			return nil, installedTarget{}, errInstalled
		}
		if !fullPGCustodyPath(v.path, v.kind) {
			return nil, installedTarget{}, errInstalled
		}
		material[i] = fullCustodyRow(v)
	}
	custody, e := json.Marshal(map[string]any{"format": "aervium-catalog-custody", "version": 1, "records": material})
	if e != nil {
		return nil, installedTarget{}, errInstalled
	}
	custody = append(custody, '\n')
	parsed, e := installedObject(custody, installedCustodyLimits)
	if e != nil {
		return nil, installedTarget{}, errInstalled
	}
	for _, row := range parsed["records"].([]any) {
		if _, ok := installedFileRow(installedMap(row)); !ok {
			return nil, installedTarget{}, errInstalled
		}
	}
	groups := make([]int64, pg.count)
	copy(groups, pg.groups[:pg.count])
	wire, e := json.Marshal(map[string]any{"format": "aervium-catalog-target", "version": 1, "fixture_id": fixture, "launch_manifest_sha256": bundle.digest, "seed_sha256": seed.digest, "source_custody_sha256": installedHash(custody), "native_profile_sha256": seed.profile, "server": map[string]any{"pid": process.PID, "lease_id": serverLease, "uid": pg.uid, "gid": pg.gid, "groups": groups, "exe_sha256": fullPGInputs[0].sha}, "socket": map[string]any{"path": installedSocket, "lease_id": socketLease, "device": socket.device, "inode": socket.inode, "uid": socket.uid, "gid": socket.gid, "mode": socket.mode}})
	if e != nil {
		return nil, installedTarget{}, errInstalled
	}
	wire = append(wire, '\n')
	target, e := observeFullInstalledTarget(wire, bundle, seed)
	if e != nil {
		return nil, installedTarget{}, e
	}
	return wire, target, nil
}

const fullControllerFrameBytes = fullCandidateBytes + 512

// Both candidates are prepared and independently checked before any output.
// Clean output EOF/Wait and the outer same-lease host teardown are still required.
func fullControllerFrames(results [2]catalogroles.Result) ([2][]byte, error) {
	var out [2][]byte
	for i, r := range results {
		if len(r.Bytes) < 2 || len(r.Bytes) > fullCandidateBytes || catalogscope.ValidateFull(r.Bytes) != nil || sha256.Sum256(r.Bytes) != r.SHA256 {
			return [2][]byte{}, errClient
		}
		peer := "runtime"
		if i == 1 {
			peer = "migrator"
		}
		var b bytes.Buffer
		b.WriteString("{\"kind\":\"candidate\",\"peer\":\"")
		b.WriteString(peer)
		b.WriteString("\",\"sha256\":\"")
		b.WriteString(hex.EncodeToString(r.SHA256[:]))
		b.WriteString("\",\"slice\":")
		b.Write(r.Bytes[:len(r.Bytes)-1])
		b.WriteString("}\n")
		if b.Len() > fullControllerFrameBytes {
			return [2][]byte{}, errClient
		}
		out[i] = b.Bytes()
	}
	return out, nil
}
func writeFullController(ctx context.Context, w io.Writer, results [2]catalogroles.Result) error {
	frames, e := fullControllerFrames(results)
	if e != nil || w == nil {
		return errClient
	}
	for _, b := range frames {
		for len(b) > 0 {
			if !fullEntryLive(ctx) {
				return errClient
			}
			n, e := w.Write(b)
			if e != nil || n < 1 || n > len(b) {
				return errClient
			}
			b = b[n:]
		}
	}
	if !fullEntryLive(ctx) {
		return errClient
	}
	return nil
}

func fullPGCustodyPath(p, kind string) bool {
	if installedCustodyPath(p, kind) || fullInstalledCustodyPath(p, kind) {
		return true
	}
	if p == "/var/run/aervium-schema-fixture" && kind == "directory" {
		return true
	}
	for _, input := range fullPGInputs {
		if p == input.path && kind == "content" || input.requested != input.path && p == input.requested && kind == "metadata" {
			return true
		}
		if kind == "directory" && (strings.HasPrefix(input.path, p+"/") || strings.HasPrefix(input.requested, p+"/")) {
			return true
		}
	}
	return false
}

// Every fixed pre-seal input and walked ancestor is required exactly once.
// The newly constructed output target/namespace is guarded separately by the
// exclusive sealer; including its own content digest here would be circular.
func fullPGInventory() map[string]string {
	out := map[string]string{fullChildBundlePath: "content", fullChildSeedPath: "content", installedSocket: "socket"}
	for _, p := range fullInstalledToolPaths {
		out[p] = "content"
	}
	for i, p := range installedFilePaths {
		kind := "content"
		if i == 3 {
			kind = "directory"
		}
		if i == 7 {
			kind = "metadata"
		}
		out[p] = kind
	}
	for _, input := range fullPGInputs {
		out[input.path] = "content"
		if input.requested != input.path {
			out[input.requested] = "metadata"
		}
	}
	paths := make([]string, 0, len(out))
	for p := range out {
		paths = append(paths, p)
	}
	for _, p := range paths {
		for parent := path.Dir(p); ; parent = path.Dir(parent) {
			if _, exists := out[parent]; !exists {
				out[parent] = "directory"
			}
			if parent == "/" {
				break
			}
		}
	}
	return out
}

func fullPGRecord(v installedFile, bundle installedBundle, seed installedSeed, socket installedSocketRecord) bool {
	if v.flags != 0 {
		return false
	}
	for _, input := range fullPGInputs {
		if v.path == input.path {
			return v.kind == "content" && v.uid == 0 && v.gid == 0 && v.links == 1 && v.bytes == input.bytes && v.sha == input.sha && fullPGMode(v.path, v.mode)
		}
		if input.requested != input.path && v.path == input.requested {
			return v.kind == "metadata" && v.uid == 0 && v.gid == 0 && v.mode == 0777 && v.links == 1 && v.bytes > 0 && v.bytes <= 256
		}
	}
	for _, tool := range bundle.tools {
		if v.path == tool.path {
			return v.kind == "content" && v.uid == 0 && v.gid == 0 && v.mode == 0555 && v.links == 1 && v.bytes == tool.bytes && v.sha == tool.sha
		}
	}
	for _, file := range seed.files {
		if v.path == file.path {
			return v == file
		}
	}
	if v.path == fullChildBundlePath || v.path == fullChildSeedPath {
		digest := bundle.digest
		if v.path == fullChildSeedPath {
			digest = seed.digest
		}
		return v.kind == "content" && v.uid == 0 && v.gid == 0 && v.mode == 0444 && v.bytes > 0 && v.bytes <= 16384 && v.links == 1 && v.sha == digest
	}
	if v.path == installedSocket {
		return v.kind == "socket" && v.device == socket.device && v.inode == socket.inode && v.uid == socket.uid && v.gid == socket.gid && v.mode == socket.mode
	}
	if v.path == "/var/run/aervium-schema-fixture" {
		return v.kind == "directory" && v.uid == seed.identities[3].uid && v.gid == seed.socket && v.mode == 0750
	}
	return v.kind == "directory" && v.uid == 0 && v.gid == 0 && v.mode&07022 == 0
}
