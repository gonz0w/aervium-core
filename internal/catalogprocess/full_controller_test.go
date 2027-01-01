// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/installerbinding"
)

func TestFullControllerPureAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d, _ := ctx.Deadline()
	frame := map[string]any{"kind": "fixture_admit", "version": 1, "fixture_id": strings.Repeat("a", 32), "launch_manifest_sha256": strings.Repeat("b", 64), "seed_sha256": strings.Repeat("c", 64), "deadline_unix_ns": d.Add(-time.Millisecond).UnixNano()}
	wire := installedTestWire(t, frame)
	r, e := readFullHostAdmission(ctx, bytes.NewReader(wire), d)
	if e != nil || r.fixture != frame["fixture_id"] {
		t.Fatal("original bound", e)
	}
	for _, bad := range [][]byte{append(slices.Clone(wire), wire...), append(slices.Clone(wire), 'x'), wire[:len(wire)-1], []byte("{}\n")} {
		if _, e := readFullHostAdmission(ctx, bytes.NewReader(bad), d); e == nil {
			t.Fatal("frame/EOF disagreement")
		}
	}
	frame["deadline_unix_ns"] = d.Add(time.Second).UnixNano()
	if _, e := readFullHostAdmission(ctx, bytes.NewReader(installedTestWire(t, frame)), d); e == nil {
		t.Fatal("clock disagreement/renewal")
	}
	if _, e := readFullHostAdmission(context.Background(), bytes.NewReader(wire), d); e == nil {
		t.Fatal("unbounded wall")
	}
	args := []string{fullInstalledToolPaths[0]}
	env := []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	if !fullControllerMetadata(args, env, "/", args[0]) {
		t.Fatal("fixed metadata")
	}
	if fullControllerMetadata(append(args, "override"), env, "/", args[0]) || fullControllerMetadata(args, append(env, "PGHOST=evil"), "/", args[0]) || fullControllerMetadata(args, env, "/tmp", args[0]) {
		t.Fatal("metadata override")
	}
	table := fdTable{n: 1}
	table.rows[0] = fdTableEntry{fd: 0, kind: 3, flags: 3}
	hash := strings.Repeat("d", 64)
	profile := fullEntryPrimitive{digest: hash, controllerFD: table}
	if !profile.matches(hash, table) || compiledFullEntryPrimitive().matches(hash, table) {
		t.Fatal("missing independent primitive expectation")
	}
	table.rows[0].kind = 2
	if profile.matches(hash, table) {
		t.Fatal("different actual descriptor")
	}
}
func fullControllerPureTargetInputs(t *testing.T) (installedBundle, installedSeed, installerbinding.Process, installedSocketRecord, []installedFile) {
	t.Helper()
	b := fullInstalledPureBundle(t)
	bundle, e := parseFullInstalledBundle(b, installedHash(b))
	if e != nil {
		t.Fatal(e)
	}
	m := installedTestMap(t, installedBase(t)["seed"])
	m["launch_manifest_sha256"] = bundle.digest
	b = installedTestWire(t, m)
	seed, e := parseInstalledSeed(b, installedHash(b), bundle)
	if e != nil {
		t.Fatal(e)
	}
	pg := seed.identities[3]
	process := installerbinding.Process{PID: 1234, UID: uint32(pg.uid), GID: uint32(pg.gid), Start: 77}
	socket := installedSocketRecord{path: installedSocket, device: 1, inode: 999, uid: pg.uid, gid: seed.socket, mode: 0770}
	rows := []installedFile{}
	inventory := fullPGInventory()
	paths := make([]string, 0, len(inventory))
	for p := range inventory {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for i, p := range paths {
		kind := inventory[p]
		v := installedFile{path: p, kind: kind, device: 1, inode: int64(1000 + i), mode: 0755}
		if kind == "content" {
			v.mode = 0444
			v.bytes = 1
			v.links = 1
			v.sha = strings.Repeat("1", 64)
		}
		if p == fullChildBundlePath {
			v.sha = bundle.digest
		}
		if p == fullChildSeedPath {
			v.sha = seed.digest
		}
		for _, file := range seed.files {
			if p == file.path {
				v = file
			}
		}
		for _, tool := range bundle.tools {
			if p == tool.path {
				v.mode = 0555
				v.bytes = tool.bytes
				v.sha = tool.sha
			}
		}
		for _, input := range fullPGInputs {
			if p == input.path {
				v.mode = 0755
				v.bytes = input.bytes
				v.sha = input.sha
			}
			if input.requested != input.path && p == input.requested {
				v.mode = 0777
				v.bytes = int64(len(path.Base(input.path)))
				v.links = 1
			}
		}
		if p == "/var/run/aervium-schema-fixture" {
			v.uid = pg.uid
			v.gid = seed.socket
			v.mode = 0750
		}
		if p == installedSocket {
			v.device = socket.device
			v.inode = socket.inode
			v.uid = socket.uid
			v.gid = socket.gid
			v.mode = socket.mode
		}
		rows = append(rows, v)
	}
	return bundle, seed, process, socket, rows
}
func TestFullControllerPureOwnedTarget(t *testing.T) {
	bundle, seed, process, socket, rows := fullControllerPureTargetInputs(t)
	assemble := func(values []installedFile) ([]byte, installedTarget, error) {
		return fullTargetBytes(bundle, seed, strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), process, socket, values)
	}
	b, target, e := assemble(rows)
	if e != nil || target.server.pid != int64(process.PID) || target.socket.inode != 999 || len(b) > 8192 {
		t.Fatal("complete actual-record shape", e)
	}
	for _, mutation := range []string{"missing", "duplicate", "outside", "pin", "permission", "socket"} {
		changed := slices.Clone(rows)
		switch mutation {
		case "missing":
			changed = changed[:len(changed)-1]
		case "duplicate":
			changed[len(changed)-1] = changed[0]
		case "outside":
			changed[0].path = "/tmp/unowned"
		case "pin", "permission":
			for i := range changed {
				if changed[i].path == "/usr/local/bin/postgres" {
					if mutation == "pin" {
						changed[i].sha = strings.Repeat("f", 64)
					} else {
						changed[i].mode = 0777
					}
				}
			}
		case "socket":
			for i := range changed {
				if changed[i].path == installedSocket {
					changed[i].inode++
				}
			}
		}
		if _, _, e := assemble(changed); e == nil {
			t.Fatal("substituted custody", mutation)
		}
	}
	if !fullPGContentPath("/usr/local/bin/postgres") || fullPGContentPath("/usr/local/bin/postgres.evil") || fullPGContentPath("/usr/local/lib") {
		t.Fatal("fixed PG content allowlist")
	}
	if _, _, groups, ok := fullPGCredentials(seed.identities[3]); !ok || len(groups) != 2 {
		t.Fatal("original postgres identity")
	}
	wrong := seed.identities[3]
	wrong.uid = 4294967296
	if _, _, _, ok := fullPGCredentials(wrong); ok {
		t.Fatal("overflow identity")
	}
	if !fullPGAliasTarget("/usr/local/lib/libicuuc.so.76.1", "libicuuc.so.76.1") || fullPGAliasTarget("/usr/local/lib/libicuuc.so.76.1", "../lib/libicuuc.so.76.1") || fullPGMode("/usr/local/bin/postgres", 0644) {
		t.Fatal("fixed loader/permission policy")
	}
}
func TestFullControllerPureCompleteOutput(t *testing.T) {
	b, e := os.ReadFile("../databaseworker/testdata/catalog-invented-public.json")
	if e != nil {
		t.Fatal(e)
	}
	var fixture struct {
		Notice     string          `json:"notice"`
		Descriptor json.RawMessage `json:"descriptor"`
	}
	if json.Unmarshal(b, &fixture) != nil || fixture.Notice != "INVENTED PUBLIC SOURCE METADATA; NOT A NATIVE PROFILE OR AUTHORITY" {
		t.Fatal("public source fixture")
	}
	var compact bytes.Buffer
	if json.Compact(&compact, fixture.Descriptor) != nil {
		t.Fatal("descriptor")
	}
	data := append(compact.Bytes(), '\n')
	r := catalogroles.Result{Bytes: data, SHA256: sha256.Sum256(data)}
	pair := [2]catalogroles.Result{r, r}
	// In-memory validation time under race instrumentation is not a
	// controller clock. Exercise expiry explicitly between the frames.
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		var output bytes.Buffer
		if writeFullController(ctx, &output, pair) != nil || bytes.Count(output.Bytes(), []byte{'\n'}) != 2 {
			t.Fatal("fixed candidate order")
		}
		lines := bytes.Split(bytes.TrimSuffix(output.Bytes(), []byte{'\n'}), []byte{'\n'})
		for i, line := range lines {
			var m struct {
				Peer  string          `json:"peer"`
				Slice json.RawMessage `json:"slice"`
			}
			if json.Unmarshal(line, &m) != nil || !bytes.Equal(append(m.Slice, '\n'), data) {
				t.Fatal("exact canonical slice")
			}
			peer := "runtime"
			if i == 1 {
				peer = "migrator"
			}
			if m.Peer != peer {
				t.Fatal("peer order")
			}
		}
		bad := pair
		bad[1].SHA256 = [32]byte{}
		var rejected bytes.Buffer
		if writeFullController(ctx, &rejected, bad) == nil || rejected.Len() != 0 || !fullEntryLive(ctx) {
			t.Fatal("invalid second digest must refuse both frames under a live deadline")
		}
		writer := &controllerDeadlineWriter{first: output.Bytes()[:len(lines[0])+1]}
		if writeFullController(ctx, writer, pair) == nil || writer.calls != 1 || !writer.matched || fullEntryLive(ctx) {
			t.Fatal("second frame must stop at the original deadline")
		}
	})
}

type controllerDeadlineWriter struct {
	calls   int
	first   []byte
	matched bool
}

func (w *controllerDeadlineWriter) Write(b []byte) (int, error) {
	w.calls++
	if w.calls == 1 {
		w.matched = bytes.Equal(b, w.first)
		time.Sleep(4 * time.Second)
	}
	return len(b), nil
}

// Detached in-memory records only: no process method, pipe, signal or Wait.
func TestFullControllerPureOriginalRetirement(t *testing.T) {
	p := &rootProcess{state: &rootProcessState{process: &os.Process{Pid: 1234}}}
	if p.originalRetired() {
		t.Fatal("PID not retirement")
	}
	p.state.waitReturned = true
	p.state.waitReaped = true
	if p.originalRetired() {
		t.Fatal("Wait not reader joins")
	}
	p.state.stdoutEOF = true
	p.state.stderrEOF = true
	if !p.originalRetired() {
		t.Fatal("original joined record")
	}
	p.state.uncertain = true
	if p.originalRetired() {
		t.Fatal("uncertainty not erased by joins")
	}
}

type entryTimingReader struct {
	*bytes.Reader
	readDeadline time.Time
	delay        time.Duration
}

func (r *entryTimingReader) Read(p []byte) (int, error) {
	time.Sleep(r.delay)
	return r.Reader.Read(p)
}

func (r *entryTimingReader) SetReadDeadline(d time.Time) error {
	r.readDeadline = d
	return nil
}

func TestFullControllerOriginalAdmissionWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithDeadline(context.Background(), start.Add(30*time.Second))
		defer cancel()
		first := start.Add(time.Second)
		frame := map[string]any{"kind": "fixture_admit", "version": 1, "fixture_id": strings.Repeat("a", 32), "launch_manifest_sha256": strings.Repeat("b", 64), "seed_sha256": strings.Repeat("c", 64)}
		reader := func(host time.Time) *entryTimingReader {
			frame["deadline_unix_ns"] = host.UnixNano()
			return &entryTimingReader{Reader: bytes.NewReader(installedTestWire(t, frame)), readDeadline: first}
		}
		// Root checks and descriptor capture consumed part of the first second.
		time.Sleep(750 * time.Millisecond)
		r := reader(start.Add(1500 * time.Millisecond))
		if _, err := readFullHostAdmission(ctx, r, first); err != nil || !r.readDeadline.Equal(first) {
			t.Error("host deadline extended original input window")
		}
		tighter := start.Add(900 * time.Millisecond)
		r = reader(tighter)
		if _, err := readFullHostAdmission(ctx, r, first); err != nil || !r.readDeadline.Equal(tighter) {
			t.Error("earlier host deadline did not tighten input")
		}
		r = reader(start.Add(20 * time.Second))
		r.delay = 250 * time.Millisecond
		if _, err := readFullHostAdmission(ctx, r, first); err == nil {
			t.Error("read completed at the original deadline")
		}
		r = reader(start.Add(20 * time.Second))
		n := r.Len()
		if _, err := readFullHostAdmission(ctx, r, first); err == nil || r.Len() != n {
			t.Error("expired first second allowed buffered admission")
		}
	})
}

// Synthetic source hypothesis only. No native table is observed or admitted.
func TestInstalledEntrySourceVector(t *testing.T) {
	rows := []fdTableEntry{{-5, 1, 1}, {-1, 1, 1}, {-2, 1, 1}, {0, 3, 35}, {1, 3, 35}, {2, 3, 35}, {3, 5, 3}}
	var expected fdTable
	expected.n = copy(expected.rows[:], rows)
	digest := strings.Repeat("d", 64)
	proposal := fullEntryPrimitive{digest: digest, controllerFD: expected}
	exercise := func(label string, input []fdTableEntry, parse, match bool) {
		t.Helper()
		var packed []byte
		for _, r := range input {
			packed = append(packed, fdTableVector(r.fd, r.kind, r.flags, "")...)
		}
		actual, err := parseFDTable(packed)
		if (err == nil) != parse {
			t.Fatalf("%s: parser", label)
		}
		if proposal.matches(digest, actual) != match || compiledFullEntryPrimitive().matches(digest, actual) || proposal.matches(strings.Repeat("c", 64), actual) {
			t.Fatalf("%s: admission", label)
		}
	}
	exercise("candidate", rows, true, true)
	for i := range rows {
		copyRows := append([]fdTableEntry(nil), rows...)
		exercise("missing", append(copyRows[:i], copyRows[i+1:]...), true, false)
		copyRows = append([]fdTableEntry(nil), rows...)
		copyRows[i].flags ^= 32
		exercise("flag", copyRows, true, false)
		copyRows[i] = rows[i]
		copyRows[i].kind = 2
		exercise("kind", copyRows, i >= 3, false)
		copyRows = append([]fdTableEntry(nil), rows[:i]...)
		copyRows = append(copyRows, rows[i])
		exercise("duplicate", append(copyRows, rows[i:]...), false, false)
	}
	for i := 0; i < len(rows)-1; i++ {
		reordered := append([]fdTableEntry(nil), rows...)
		reordered[i], reordered[i+1] = reordered[i+1], reordered[i]
		exercise("swapped", reordered, i < 2, false)
	}
	for _, fd := range []int32{-3, -4, -6} {
		changed := append([]fdTableEntry(nil), rows[:3]...)
		changed = append(changed, fdTableEntry{fd, 1, 1})
		exercise("unexpected pseudo", append(changed, rows[3:]...), true, false)
	}
	for _, kind := range []int32{1, 2, 3, 5} {
		exercise("extra", append(rows, fdTableEntry{4, kind, 3}), true, false)
	}
	moved := append([]fdTableEntry(nil), rows...)
	moved[6].fd = 4
	exercise("unproven queue number", moved, true, false)
}
