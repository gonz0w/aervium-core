// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type installedVector struct {
	Name, Shape, Wire        string
	ProposedSemanticExpected string `json:"proposed_semantic_expected"`
}

func installedVectors(t *testing.T) []installedVector {
	t.Helper()
	b, e := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-vectors-v1.json")
	if e != nil {
		t.Fatal(e)
	}
	var data struct{ Vectors []installedVector }
	if json.Unmarshal(b, &data) != nil || len(data.Vectors) != 26 {
		t.Fatal("proposal vectors missing")
	}
	return data.Vectors
}
func installedBase(t *testing.T) map[string][]byte {
	t.Helper()
	r := map[string][]byte{}
	for _, v := range installedVectors(t) {
		if strings.HasSuffix(v.Name, "synthetic-shape") {
			r[v.Shape] = []byte(v.Wire)
		}
	}
	if len(r) != 5 {
		t.Fatal("independent proposal base missing")
	}
	return r
}
func installedTestChain(t *testing.T) (map[string][]byte, installedBundle, installedSeed, installedTarget) {
	t.Helper()
	b := installedBase(t)
	bundle, e := parseInstalledBundle(b["bundle"], installedHash(b["bundle"]))
	if e != nil {
		t.Fatal(e)
	}
	seed, e := parseInstalledSeed(b["seed"], installedHash(b["seed"]), bundle)
	if e != nil {
		t.Fatal(e)
	}
	// Expected process/socket values are independently specified test data,
	// NOT taken from the observed target or supplied by production parsing.
	target := installedTarget{digest: installedHash(b["target"]), fixture: strings.Repeat("b", 32), bundle: bundle.digest, seed: seed.digest,
		custody: fmt.Sprintf("%064x", 61), profile: fmt.Sprintf("%064x", 51),
		server: installedServer{pid: 1234, uid: 103, gid: 203, groups: [3]int64{203, 302, 0}, count: 2, lease: strings.Repeat("c", 32), exe: fmt.Sprintf("%064x", 60)},
		socket: installedSocketRecord{path: installedSocket, lease: strings.Repeat("d", 32), device: 1, inode: 999, uid: 103, gid: 302, mode: 0770}}
	if _, e := parseInstalledTarget(b["target"], target, bundle, seed); e != nil {
		t.Fatal(e)
	}
	return b, bundle, seed, target
}
func installedTestMap(t *testing.T, b []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var r map[string]any
	if d.Decode(&r) != nil {
		t.Fatal("test decode failed")
	}
	return r
}
func installedTestWire(t *testing.T, m any) []byte {
	t.Helper()
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	return append(b, '\n')
}
func installedPath(m map[string]any, path ...string) map[string]any {
	for _, p := range path {
		m = m[p].(map[string]any)
	}
	return m
}

func TestInstalledProposalVectors(t *testing.T) {
	_, bundle, seed, target := installedTestChain(t)
	for _, v := range installedVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			b := []byte(v.Wire)
			var err error
			switch v.Shape {
			case "bundle":
				_, err = parseInstalledBundle(b, installedHash(b))
			case "seed":
				_, err = parseInstalledSeed(b, installedHash(b), bundle)
			case "target":
				target.digest = installedHash(b)
				_, err = parseInstalledTarget(b, target, bundle, seed)
			case "host_admit":
				_, err = parseInstalledAdmission(b, target.fixture, bundle, seed)
			case "candidate":
				_, err = parseInstalledCandidate(b, "runtime")
			default:
				t.Fatal("unknown vector")
			}
			if (err == nil) != (v.ProposedSemanticExpected == "ACCEPT-SHAPE-ONLY") {
				t.Fatalf("semantic expectation mismatch: %v", err)
			}
		})
	}
}

func TestInstalledNestedKeyAndTypeFaults(t *testing.T) {
	base, bundle, seed, target := installedTestChain(t)
	check := func(shape string, b []byte) error {
		switch shape {
		case "bundle":
			_, e := parseInstalledBundle(b, installedHash(b))
			return e
		case "seed":
			_, e := parseInstalledSeed(b, installedHash(b), bundle)
			return e
		case "target":
			want := target
			want.digest = installedHash(b)
			_, e := parseInstalledTarget(b, want, bundle, seed)
			return e
		case "host_admit":
			_, e := parseInstalledAdmission(b, target.fixture, bundle, seed)
			return e
		case "candidate":
			_, e := parseInstalledCandidate(b, "runtime")
			return e
		}
		return errInstalled
	}
	for _, shape := range []string{"bundle", "seed", "target", "host_admit", "candidate"} {
		var visit func(map[string]any, []string)
		visit = func(m map[string]any, path []string) {
			for k, v := range m {
				if child, ok := v.(map[string]any); ok {
					visit(child, append(slices.Clone(path), k))
				}
				for _, mutation := range []string{"missing", "wrong-type"} {
					t.Run(shape+"/"+strings.Join(path, "/")+"/"+k+"/"+mutation, func(t *testing.T) {
						obj := installedTestMap(t, base[shape])
						row := installedPath(obj, path...)
						if mutation == "missing" {
							delete(row, k)
						} else {
							if _, yes := v.(string); yes {
								row[k] = true
							} else {
								row[k] = "invalid"
							}
						}
						if check(shape, installedTestWire(t, obj)) == nil {
							t.Fatal("accepted nested key/type fault")
						}
					})
				}
			}
			t.Run(shape+"/"+strings.Join(path, "/")+"/unknown", func(t *testing.T) {
				obj := installedTestMap(t, base[shape])
				installedPath(obj, path...)["unexpected"] = true
				if check(shape, installedTestWire(t, obj)) == nil {
					t.Fatal("accepted unknown key")
				}
			})
		}
		visit(installedTestMap(t, base[shape]), nil)
	}
}

func TestInstalledIdentityAndSourcePolicies(t *testing.T) {
	base, bundle, _, _ := installedTestChain(t)
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"root-extra-group", func(m map[string]any) { installedPath(m, "identities", "controller")["groups"] = []any{0, 301} }},
		{"peer-root", func(m map[string]any) { installedPath(m, "identities", "runtime")["uid"] = 0 }},
		{"same-uid", func(m map[string]any) { installedPath(m, "identities", "runtime")["uid"] = 102 }},
		{"same-primary-gid", func(m map[string]any) { installedPath(m, "identities", "runtime")["gid"] = 202 }},
		{"operator-private", func(m map[string]any) { installedPath(m, "groups")["operator"] = 201 }},
		{"same-common-gid", func(m map[string]any) { installedPath(m, "groups")["operator"] = 302 }},
		{"extra-effective-group", func(m map[string]any) {
			installedPath(m, "identities", "runtime")["groups"] = []any{201, 301, 302, 303}
		}},
		{"missing-effective-group", func(m map[string]any) { installedPath(m, "identities", "runtime")["groups"] = []any{201, 302} }},
		{"duplicate-group", func(m map[string]any) { installedPath(m, "identities", "runtime")["groups"] = []any{201, 301, 301} }},
		{"unsorted-groups", func(m map[string]any) { installedPath(m, "identities", "runtime")["groups"] = []any{301, 201, 302} }},
		{"postgres-operator", func(m map[string]any) { installedPath(m, "identities", "postgres")["groups"] = []any{203, 301, 302} }},
		{"uid-one-over", func(m map[string]any) { installedPath(m, "identities", "runtime")["uid"] = int64(2147483648) }},
		{"protected-password-path", func(m map[string]any) { installedPath(m, "files", "pwd_db")["path"] = "/etc/spwd.db" }},
		{"password-content", func(m map[string]any) { installedPath(m, "files", "pwd_db")["sha256"] = strings.Repeat("a", 64) }},
		{"directory-size", func(m map[string]any) { installedPath(m, "files", "pgdata")["bytes"] = 4096 }},
		{"directory-links", func(m map[string]any) { installedPath(m, "files", "pgdata")["links"] = 2 }},
		{"directory-digest", func(m map[string]any) { installedPath(m, "files", "pgdata")["sha256"] = strings.Repeat("a", 64) }},
		{"source-alias", func(m map[string]any) { installedPath(m, "files", "ident")["inode"] = 100 }},
		{"negative-device", func(m map[string]any) { installedPath(m, "files", "hba")["device"] = -1 }},
		{"zero-inode", func(m map[string]any) { installedPath(m, "files", "hba")["inode"] = 0 }},
		{"hardlink", func(m map[string]any) { installedPath(m, "files", "hba")["links"] = 2 }},
		{"set-id", func(m map[string]any) { installedPath(m, "files", "hba")["mode"] = 04600 }},
		{"native-flags", func(m map[string]any) { installedPath(m, "files", "hba")["flags"] = 1 }},
		{"hba-access", func(m map[string]any) { installedPath(m, "files", "hba")["mode"] = 0644 }},
		{"hba-size", func(m map[string]any) { installedPath(m, "files", "hba")["bytes"] = 65537 }},
		{"public-size", func(m map[string]any) { installedPath(m, "files", "passwd")["bytes"] = 1048577 }},
		{"metadata-size", func(m map[string]any) { installedPath(m, "files", "pwd_db")["bytes"] = 8388609 }},
		{"binary-size", func(m map[string]any) { installedPath(m, "files", "getent")["bytes"] = 8388609 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := installedTestMap(t, base["seed"])
			c.mutate(m)
			b := installedTestWire(t, m)
			if _, e := parseInstalledSeed(b, installedHash(b), bundle); e == nil {
				t.Fatal("accepted identity/source fault")
			}
		})
	}
}

func TestInstalledIndependentBindings(t *testing.T) {
	base, bundle, seed, target := installedTestChain(t)
	for _, pin := range []string{"", strings.Repeat("z", 64), strings.Repeat("e", 64)} {
		if r, e := parseInstalledBundle(base["bundle"], pin); e == nil || r != (installedBundle{}) {
			t.Fatal("bundle accepted absent/wrong independent pin")
		}
		if r, e := parseInstalledSeed(base["seed"], pin, bundle); e == nil || r != (installedSeed{}) {
			t.Fatal("seed accepted absent/wrong independent pin")
		}
	}
	for _, key := range []string{"launch_manifest_sha256", "source_inventory_sha256"} {
		m := installedTestMap(t, base["seed"])
		m[key] = strings.Repeat("e", 64)
		b := installedTestWire(t, m)
		if _, e := parseInstalledSeed(b, installedHash(b), bundle); e == nil {
			t.Fatal("seed accepted foreign binding")
		}
	}
	for _, key := range []string{"fixture_id", "launch_manifest_sha256", "seed_sha256", "source_custody_sha256", "native_profile_sha256"} {
		m := installedTestMap(t, base["target"])
		n := 64
		if key == "fixture_id" {
			n = 32
		}
		m[key] = strings.Repeat("e", n)
		b := installedTestWire(t, m)
		want := target
		want.digest = installedHash(b)
		if _, e := parseInstalledTarget(b, want, bundle, seed); e == nil {
			t.Fatal("target accepted foreign binding")
		}
	}
	for _, path := range [][]string{{"server", "pid"}, {"server", "lease_id"}, {"server", "exe_sha256"}, {"socket", "inode"}, {"socket", "lease_id"}, {"socket", "mode"}} {
		m := installedTestMap(t, base["target"])
		row := installedPath(m, path[0])
		if _, ok := row[path[1]].(string); ok {
			row[path[1]] = strings.Repeat("e", len(row[path[1]].(string)))
		} else {
			row[path[1]] = 9999
		}
		b := installedTestWire(t, m)
		want := target
		want.digest = installedHash(b)
		if _, e := parseInstalledTarget(b, want, bundle, seed); e == nil {
			t.Fatal("target accepted independent held-record substitution")
		}
	}
	for _, tool := range installedToolNames {
		m := installedTestMap(t, base["bundle"])
		installedPath(m, "tools", tool)["path"] = "/tmp/alias"
		b := installedTestWire(t, m)
		if _, e := parseInstalledBundle(b, installedHash(b)); e == nil {
			t.Fatal("accepted executable alias")
		}
	}
	for _, key := range []string{"sha256", "bytes"} {
		m := installedTestMap(t, base["bundle"])
		row := installedPath(m, "tools", "worker")
		if key == "sha256" {
			row[key] = strings.Repeat("e", 64)
		} else {
			row[key] = 14323978
		}
		b := installedTestWire(t, m)
		if _, e := parseInstalledBundle(b, installedHash(b)); e == nil {
			t.Fatal("accepted replaced frozen worker")
		}
	}
}

func TestInstalledCustodyMaterial(t *testing.T) {
	rows := []any{
		map[string]any{"path": "/", "kind": "directory", "device": 1, "inode": 1, "uid": 0, "gid": 0, "mode": 0755, "flags": 0},
		map[string]any{"path": "/etc/pwd.db", "kind": "metadata", "device": 1, "inode": 2, "uid": 0, "gid": 0, "mode": 0644, "flags": 0, "bytes": 128, "links": 1},
	}
	want := []installedFile{{path: "/", kind: "directory", device: 1, inode: 1, mode: 0755}, {path: "/etc/pwd.db", kind: "metadata", device: 1, inode: 2, mode: 0644, bytes: 128, links: 1}}
	m := map[string]any{"format": "aervium-catalog-custody", "version": 1, "records": rows}
	b := installedTestWire(t, m)
	r, e := parseInstalledCustody(b, installedHash(b), want)
	if e != nil || !slices.Equal(r, want) {
		t.Fatal("custody comparison failed", e)
	}
	r[0].inode = 999
	if r, e := parseInstalledCustody(b, installedHash(b), want); e != nil || r[0].inode != 1 {
		t.Fatal("result not detached")
	}
	for _, p := range []string{"", "/etc/spwd.db", "/etc/master.passwd", "/etc/../etc/pwd.db", "/etc/pwd.db/", "//etc/pwd.db", "/etc/pwd.db/foreign", "/usr/local/libexec/arbitrary"} {
		if installedCustodyPath(p, "metadata") || installedCustodyPath(p, "directory") {
			t.Fatal("accepted unsafe custody path", p)
		}
	}
	bad := slices.Clone(want)
	bad[1].inode = 3
	if _, e := parseInstalledCustody(b, installedHash(b), bad); e == nil {
		t.Fatal("accepted substituted record")
	}
	if _, e := parseInstalledCustody(b, installedHash(b), want[:1]); e == nil {
		t.Fatal("accepted missing independent record")
	}
	rows[0], rows[1] = rows[1], rows[0]
	b = installedTestWire(t, m)
	if _, e := parseInstalledCustody(b, installedHash(b), []installedFile{want[1], want[0]}); e == nil {
		t.Fatal("accepted unsorted custody")
	}
}

type installedReadStep struct {
	b []byte
	e error
}
type installedStepReader struct{ steps []installedReadStep }

func (r *installedStepReader) Read(b []byte) (int, error) {
	if len(r.steps) == 0 {
		return 0, io.EOF
	}
	s := &r.steps[0]
	n := copy(b, s.b)
	s.b = s.b[n:]
	if len(s.b) > 0 {
		return n, nil
	}
	e := s.e
	r.steps = r.steps[1:]
	return n, e
}
func installedTestContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 2*time.Second)
}

func TestInstalledCandidateStreams(t *testing.T) {
	base, _, _, _ := installedTestChain(t)
	first := base["candidate"]
	m := installedTestMap(t, first)
	m["peer"] = "migrator"
	second := installedTestWire(t, m)
	good := append(slices.Clone(first), second...)
	for _, chunk := range []int{1, 17, 256, 4096} {
		t.Run(fmt.Sprint(chunk), func(t *testing.T) {
			steps := []installedReadStep{}
			for start := 0; start < len(good); start += chunk {
				end := min(len(good), start+chunk)
				steps = append(steps, installedReadStep{b: good[start:end]})
			}
			steps[len(steps)-1].e = io.EOF
			ctx, cancel := installedTestContext(t)
			defer cancel()
			r, e := readInstalledCandidates(ctx, &installedStepReader{steps})
			if e != nil || len(r[0].Bytes) != 1005 || len(r[1].Bytes) != 1005 || fmt.Sprintf("%x", r[0].SHA256) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
				t.Fatal("independent golden/stream mismatch", e)
			}
		})
	}
	cases := map[string][]byte{"empty": nil, "one": first, "partial-second": append(slices.Clone(first), second[:len(second)-1]...), "wrong-order": append(slices.Clone(second), first...), "third": append(slices.Clone(good), first...), "trailing": append(slices.Clone(good), ' '), "late-second-failure": append(slices.Clone(first), []byte("{}\n")...), "frame-overflow": append(bytes.Repeat([]byte{'x'}, 2048), '\n'), "lifetime-overflow": bytes.Repeat([]byte{'x'}, 4097)}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := installedTestContext(t)
			defer cancel()
			r, e := readInstalledCandidates(ctx, bytes.NewReader(b))
			if e == nil || len(r[0].Bytes) != 0 || len(r[1].Bytes) != 0 {
				t.Fatal("partial batch escaped failure")
			}
		})
	}
	for _, steps := range [][]installedReadStep{{{b: good, e: io.ErrUnexpectedEOF}}, {{b: good}, {e: io.ErrClosedPipe}}, {{b: first}, {b: nil, e: nil}}} {
		ctx, cancel := installedTestContext(t)
		r, e := readInstalledCandidates(ctx, &installedStepReader{steps})
		cancel()
		if e == nil || len(r[0].Bytes) != 0 {
			t.Fatal("error/zero-progress read accepted")
		}
	}
}

type installedBlockedReader struct {
	prefix           []byte
	entered, release chan struct{}
	once             sync.Once
}

func (r *installedBlockedReader) Read(b []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(b, r.prefix)
		r.prefix = r.prefix[n:]
		return n, nil
	}
	r.once.Do(func() { close(r.entered) })
	<-r.release
	return 0, io.EOF
}

func TestInstalledDeadlineAndReadJoin(t *testing.T) {
	base, bundle, seed, target := installedTestChain(t)
	m := installedTestMap(t, base["host_admit"])
	m["deadline_unix_ns"] = time.Now().Add(time.Second).UnixNano()
	wire := installedTestWire(t, m)
	ctx, cancel := installedTestContext(t)
	defer cancel()
	if r, e := readInstalledAdmission(ctx, bytes.NewReader(wire), target.fixture, bundle, seed); e != nil || r.fixture != target.fixture {
		t.Fatal("host stream failed", e)
	}
	for _, b := range [][]byte{append(slices.Clone(wire), wire...), wire[:len(wire)-1], append(slices.Clone(wire), ' ')} {
		if r, e := readInstalledAdmission(ctx, bytes.NewReader(b), target.fixture, bundle, seed); e == nil || r != (installedAdmission{}) {
			t.Fatal("invalid admission stream accepted")
		}
	}
	for _, badctx := range []context.Context{nil, context.Background()} {
		if _, e := readInstalledAdmission(badctx, bytes.NewReader(wire), target.fixture, bundle, seed); e == nil {
			t.Fatal("unbounded context accepted")
		}
	}
	m["deadline_unix_ns"] = time.Now().Add(-time.Second).UnixNano()
	if _, e := readInstalledAdmission(ctx, bytes.NewReader(installedTestWire(t, m)), target.fixture, bundle, seed); e == nil {
		t.Fatal("expired wall accepted")
	}
	child, stop := context.WithCancel(ctx)
	r := &installedBlockedReader{prefix: wire, entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		v, e := readInstalledAdmission(child, r, target.fixture, bundle, seed)
		if v != (installedAdmission{}) {
			done <- fmt.Errorf("partial result")
		} else {
			done <- e
		}
	}()
	<-r.entered
	stop()
	select {
	case <-done:
		t.Fatal("cancellation invented blocked read join")
	default:
	}
	close(r.release)
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("late EOF revived cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("read did not join")
	}
}

func TestInstalledPreflightGrammarAndBudgets(t *testing.T) {
	base := installedBase(t)
	for _, shape := range []string{"bundle", "seed", "target", "host_admit", "candidate"} {
		b := base[shape]
		l := map[string]struct{ bytes, depth, nodes, container, text int }{"bundle": {16384, 5, 256, 16, 128}, "seed": {16384, 6, 512, 16, 256}, "target": {8192, 5, 256, 16, 128}, "host_admit": {512, 2, 16, 6, 64}, "candidate": {2048, 5, 128, 11, 64}}[shape]
		limits := installedBundleLimits
		limits.Bytes, limits.Depth, limits.Nodes, limits.Container, limits.String = l.bytes, l.depth, l.nodes, l.container, l.text
		for _, bad := range [][]byte{append([]byte(" "), b...), append(slices.Clone(b), '\n'), b[:len(b)-1], bytes.Replace(b, []byte(`"kind"`), []byte(`"\u006bind"`), 1), append(bytes.Repeat([]byte{'x'}, l.bytes), '\n')} {
			if bytes.Equal(b, bad) {
				continue
			}
			if _, e := installedObject(bad, limits); e == nil {
				t.Fatal("accepted noncanonical/overbound bytes", shape)
			}
		}
	}
	for _, b := range []string{"{\"x\":01}\n", "{\"x\":-0}\n", "{\"x\":1.0}\n", "{\"x\":1e0}\n", "{\"x\":9223372036854775808}\n", "{\"x\":\"\\n\"}\n", "{\"x\":\"é\"}\n", "{\"x\":true,\"x\":false}\n", "{\"z\":0,\"a\":1}\n"} {
		if _, e := installedObject([]byte(b), installedBundleLimits); e == nil {
			t.Fatal("bad grammar accepted")
		}
	}
	// Independent exact/one-over grammar metrics. These generic objects are
	// deliberately NOT semantically valid installed formats or native budgets.
	l := installedBundleLimits
	for _, metric := range []string{"bytes", "depth", "nodes", "container", "string"} {
		t.Run(metric, func(t *testing.T) {
			b := []byte("{\"x\":\"abc\"}\n")
			switch metric {
			case "bytes":
				l.Bytes = len(b)
			case "depth":
				l.Depth = 2
			case "nodes":
				l.Nodes = 3
			case "container":
				l.Container = 1
			case "string":
				l.String = 3
			}
			if _, e := installedObject(b, l); e != nil {
				t.Fatal("exact cap rejected")
			}
			switch metric {
			case "bytes":
				l.Bytes--
			case "depth":
				l.Depth--
			case "nodes":
				l.Nodes--
			case "container":
				b = []byte("{\"x\":0,\"y\":0}\n")
				l.Bytes = 100
				l.Nodes = 100
			case "string":
				l.String--
			}
			if _, e := installedObject(b, l); e == nil {
				t.Fatal("one-over accepted")
			}
			l = installedBundleLimits
		})
	}
}

func TestInstalledSliceSemanticFaults(t *testing.T) {
	base := installedBase(t)["candidate"]
	for i := 0; i < 4; i++ {
		for _, key := range []string{"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until", "configuration"} {
			for _, fault := range []string{"missing", "value"} {
				t.Run(fmt.Sprintf("role-%d/%s/%s", i, key, fault), func(t *testing.T) {
					m := installedTestMap(t, base)
					s := installedPath(m, "slice")
					row := s["roles"].([]any)[i].(map[string]any)
					if fault == "missing" {
						delete(row, key)
					} else {
						switch value := row[key].(type) {
						case bool:
							row[key] = !value
						case string:
							row[key] = "aervium_foreign"
						case json.Number:
							row[key] = 0
						default:
							row[key] = []any{}
						}
					}
					// Match the altered inner digest so rejection must be due to
					// semantics/caps, not merely a stale outer digest.
					m["sha256"] = installedHash(installedTestWire(t, s))
					if r, e := parseInstalledCandidate(installedTestWire(t, m), "runtime"); e == nil || len(r.Bytes) != 0 {
						t.Fatal("altered role accepted")
					}
				})
			}
		}
	}
	for _, key := range []string{"settings", "memberships"} {
		m := installedTestMap(t, base)
		s := installedPath(m, "slice")
		s[key] = []any{true}
		m["sha256"] = installedHash(installedTestWire(t, s))
		if _, e := parseInstalledCandidate(installedTestWire(t, m), "runtime"); e == nil {
			t.Fatal("denial row accepted")
		}
	}
}

func TestInstalledPreflightBeforeAllocation(t *testing.T) {
	// These are invalid generic shapes, not an admitted semantic object.
	for _, l := range []struct {
		name string
		cap  int
	}{{"bundle", 128}, {"seed", 256}, {"target", 128}, {"custody", 256}, {"host", 64}, {"candidate", 64}} {
		b := []byte("{\"x\":\"" + strings.Repeat("x", l.cap+1) + "\"}\n")
		limits := installedSeedLimits
		limits.String = l.cap
		if n := testing.AllocsPerRun(20, func() {
			if _, e := installedObject(b, limits); e == nil {
				panic("unbounded string accepted")
			}
		}); n != 0 {
			t.Fatalf("%s allocated before string rejection: %v", l.name, n)
		}
	}
}

func TestInstalledStreamArithmeticCaps(t *testing.T) {
	// The stream counter's exact caps are not semantic acceptance. Use an
	// explicitly synthetic visitor to observe fixed-buffer arithmetic alone.
	for _, cap := range []int{512, 2048} {
		for _, count := range []int{1, 2} {
			if cap == 512 && count == 2 {
				continue
			}
			wire := bytes.Repeat(append(bytes.Repeat([]byte{'x'}, cap-1), '\n'), count)
			ctx, cancel := installedTestContext(t)
			defer cancel()
			calls := 0
			visit := func(b []byte, i int) error {
				if len(b) != cap || i != calls {
					return errInstalled
				}
				calls++
				return nil
			}
			deadline, _ := ctx.Deadline()
			if e := installedReadFrames(ctx, bytes.NewReader(wire), deadline, cap, count, visit); e != nil || calls != count {
				t.Fatal("exact frame/lifetime cap rejected")
			}
			wire = append(wire, 'x')
			calls = 0
			if e := installedReadFrames(ctx, bytes.NewReader(wire), deadline, cap, count, visit); e == nil {
				t.Fatal("lifetime one-over accepted")
			}
			calls = 0
			wire = append(bytes.Repeat([]byte{'x'}, cap), '\n')
			if e := installedReadFrames(ctx, bytes.NewReader(wire), deadline, cap, count, visit); e == nil {
				t.Fatal("frame one-over accepted")
			}
		}
	}
}

func TestInstalledSerializedDeadlineDoesNotRenew(t *testing.T) {
	base, bundle, seed, target := installedTestChain(t)
	m := installedTestMap(t, base["host_admit"])
	m["deadline_unix_ns"] = time.Now().Add(100 * time.Millisecond).UnixNano()
	ctx, cancel := installedTestContext(t)
	defer cancel()
	r := &installedBlockedReader{prefix: installedTestWire(t, m), entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		v, e := readInstalledAdmission(ctx, r, target.fixture, bundle, seed)
		if v != (installedAdmission{}) {
			done <- fmt.Errorf("expired result")
		} else {
			done <- e
		}
	}()
	<-r.entered
	// Hold the actual EOF read beyond the serialized earlier bound. Releasing
	// it must not revive an admission under the still-live original context.
	timer := time.NewTimer(150 * time.Millisecond)
	<-timer.C
	select {
	case <-done:
		t.Fatal("invented blocked EOF join")
	default:
	}
	close(r.release)
	if e := <-done; e == nil {
		t.Fatal("serialized deadline renewed at EOF")
	}
}

func TestInstalledRedactionAndDetachedInputs(t *testing.T) {
	base, bundle, seed, target := installedTestChain(t)
	for _, v := range []any{bundle, seed, target, target.server, target.socket, seed.files[0], seed.identities[1], errInstalled} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			s := fmt.Sprintf(format, v)
			for _, canary := range []string{target.fixture, bundle.digest, "1234", installedPGData, "pg_hba.conf", "aervium_migrate"} {
				if strings.Contains(s, canary) {
					t.Fatal("comparison detail leaked")
				}
			}
		}
	}
	b := slices.Clone(base["bundle"])
	r, e := parseInstalledBundle(b, installedHash(b))
	if e != nil {
		t.Fatal(e)
	}
	clear(b)
	if r != bundle {
		t.Fatal("parsed bundle aliases input")
	}
	// Independent consumers may share immutable bytes/expected values; none
	// changes another's result or exposes a mutable parsed tree.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, e := parseInstalledSeed(base["seed"], seed.digest, bundle); e != nil || r != seed {
				t.Error("concurrent independent parse failed")
			}
		}()
	}
	wg.Wait()
}
