// SPDX-License-Identifier: BSD-3-Clause
package durableconfig_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

func example(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
	if err != nil {
		t.Fatal("cannot read synthetic example")
	}
	return b
}

func replace(t testing.TB, b []byte, old, new string) []byte {
	t.Helper()
	if bytes.Count(b, []byte(old)) != 1 {
		t.Fatal("ambiguous test substitution")
	}
	return bytes.Replace(b, []byte(old), []byte(new), 1)
}

func reject(t testing.TB, b []byte) {
	t.Helper()
	c, err := durableconfig.Parse(b)
	if c != nil || err != durableconfig.ErrConfig {
		t.Fatal("expected fixed rejection without partial config")
	}
}

func admit(t testing.TB, b []byte) *durableconfig.Config {
	t.Helper()
	c, err := durableconfig.Parse(b)
	if err != nil || c == nil {
		t.Fatal("expected admitted synthetic config")
	}
	return c
}

func TestExampleAndDetachedValues(t *testing.T) {
	c := admit(t, example(t))
	v, err := c.Values()
	if err != nil || v.AccountID != "111111111111" || v.Owners != (durableconfig.Owners{WriterUID: 20001, MigratorUID: 20002, PostgresUID: 770, OperatorGID: 20003, SocketGID: 20004}) || v.Database.Name != "aervium_lab" || v.Database.Port != 55432 || v.Listen.IAMPort != 18443 || v.Listen.STSPort != 18444 {
		t.Fatal("incorrect example values")
	}
	config, lock, err := c.ControlFiles()
	if err != nil || config != "/usr/local/etc/aervium-control/config-v1.json" || lock != "/usr/local/etc/aervium-control/environment.lock" {
		t.Fatal("incorrect fixed control filenames")
	}
	want := [8]durableconfig.Target{
		{Kind: "control", Path: "/usr/local/etc/aervium-control"}, {Kind: "state", Path: "/var/db/aervium-state"},
		{Kind: "key", Path: "/usr/local/etc/aervium-keys"}, {Kind: "database-data", Path: "/var/db/aervium-pg"},
		{Kind: "socket", Path: "/var/run/aervium-pg"}, {Kind: "backup", Path: "/var/backups/aervium"},
		{Kind: "export", Path: "/var/log/aervium-export"}, {Kind: "profile", Path: "/var/db/aervium-profiles"},
	}
	targets, err := c.Targets()
	if err != nil || targets != want {
		t.Fatal("incorrect target derivation/order")
	}
	v.Paths.KeyFile = "/wrong/file"
	v.Owners.WriterUID = 0
	targets[0].Path = "/wrong"
	again, err := c.Targets()
	values, valueErr := c.Values()
	if err != nil || valueErr != nil || again != want || values.Owners.WriterUID != 20001 {
		t.Fatal("snapshot mutation changed admitted config")
	}
	for _, item := range []any{c, values, values.Database, values.Paths, again} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			printed := fmt.Sprintf(format, item)
			if strings.Contains(printed, "/var/") || strings.Contains(printed, "aervium_lab") || strings.Contains(printed, "111111111111") {
				t.Fatal("diagnostic metadata disclosure")
			}
		}
	}
}

func TestZeroAndNilConfig(t *testing.T) {
	for _, c := range []*durableconfig.Config{nil, {}} {
		v, err := c.Values()
		if err != durableconfig.ErrConfig || v != (durableconfig.Values{}) {
			t.Fatal("zero config yielded values")
		}
		p, err := c.Targets()
		if err != durableconfig.ErrConfig || p != ([8]durableconfig.Target{}) {
			t.Fatal("zero config yielded targets")
		}
		a, b, err := c.ControlFiles()
		if err != durableconfig.ErrConfig || a != "" || b != "" {
			t.Fatal("zero config yielded filenames")
		}
	}
}

// The table is the admitted member inventory, independent of parser callbacks.
var members = map[string][]string{
	"":         {"format", "version", "account_id", "owners", "database", "paths", "listen"},
	"owners":   {"writer_uid", "migrator_uid", "postgres_uid", "operator_gid", "socket_gid"},
	"database": {"name", "socket_dir", "port", "data_dir"},
	"paths":    {"control_dir", "state_dir", "key_file", "backup_dir", "export_dir", "profile_dir"},
	"listen":   {"iam_port", "sts_port"},
}

func objectFixture(t testing.TB, group string) (map[string]json.RawMessage, map[string]json.RawMessage) {
	t.Helper()
	var root map[string]json.RawMessage
	if json.Unmarshal(example(t), &root) != nil {
		t.Fatal("invalid example")
	}
	if group == "" {
		return root, root
	}
	var child map[string]json.RawMessage
	if json.Unmarshal(root[group], &child) != nil {
		t.Fatal("invalid example group")
	}
	return root, child
}

func encode(t testing.TB, root, child map[string]json.RawMessage, group string) []byte {
	t.Helper()
	if group != "" {
		b, err := json.Marshal(child)
		if err != nil {
			t.Fatal("invalid test child")
		}
		root[group] = b
	}
	b, err := json.Marshal(root)
	if err != nil {
		t.Fatal("invalid test root")
	}
	return b
}

func TestExactMembersAndTypes(t *testing.T) {
	for group, names := range members {
		root, child := objectFixture(t, group)
		child["unapproved"] = json.RawMessage(`1`)
		reject(t, encode(t, root, child, group))
		for _, name := range names {
			t.Run(group+"/"+name, func(t *testing.T) {
				root, child := objectFixture(t, group)
				delete(child, name)
				reject(t, encode(t, root, child, group))
				for _, bad := range []string{`null`, `true`, `false`, `[]`, `{}`, `""`, `0`, `{"deeper":{"value":1}}`} {
					root, child = objectFixture(t, group)
					child[name] = json.RawMessage(bad)
					reject(t, encode(t, root, child, group))
				}
				b := example(t)
				needle := `"` + name + `":`
				_, child = objectFixture(t, group)
				value := string(child[name])
				reject(t, replace(t, b, needle, needle+value+`,`+needle))
				alias := `"\u` + fmt.Sprintf("%04x", name[0]) + name[1:] + `":`
				reject(t, replace(t, b, needle, alias+value+`,`+needle))
				admit(t, replace(t, b, needle, alias))
				reject(t, replace(t, b, needle, `"`+strings.ToUpper(name)+`":`))
			})
		}
	}
}

func TestIntegerTokensAndBounds(t *testing.T) {
	for _, item := range []struct {
		group, name string
		min, max    uint64
	}{
		{"", "version", 1, 1}, {"owners", "writer_uid", 1, 2147483647},
		{"owners", "migrator_uid", 1, 2147483647}, {"owners", "postgres_uid", 1, 2147483647},
		{"owners", "operator_gid", 1, 2147483647}, {"owners", "socket_gid", 1, 2147483647},
		{"database", "port", 1, 65535}, {"listen", "iam_port", 1024, 65535}, {"listen", "sts_port", 1024, 65535},
	} {
		t.Run(item.name, func(t *testing.T) {
			for _, n := range []uint64{item.min, item.max} {
				root, child := objectFixture(t, item.group)
				child[item.name] = json.RawMessage(fmt.Sprint(n))
				admit(t, encode(t, root, child, item.group))
			}
			for _, bad := range []string{fmt.Sprint(item.min - 1), fmt.Sprint(item.max + 1), `-1`, `-0`, `1.0`, `1e0`, `1E+0`, `"1"`, `18446744073709551616`} {
				root, child := objectFixture(t, item.group)
				child[item.name] = json.RawMessage(bad)
				reject(t, encode(t, root, child, item.group))
			}
		})
	}
	for _, pair := range [][2]string{{"writer_uid", "migrator_uid"}, {"writer_uid", "postgres_uid"}, {"migrator_uid", "postgres_uid"}, {"operator_gid", "socket_gid"}} {
		root, child := objectFixture(t, "owners")
		child[pair[0]] = child[pair[1]]
		reject(t, encode(t, root, child, "owners"))
	}
	root, child := objectFixture(t, "owners")
	child["writer_uid"] = child["operator_gid"]
	admit(t, encode(t, root, child, "owners"))
	root, child = objectFixture(t, "listen")
	child["iam_port"] = child["sts_port"]
	reject(t, encode(t, root, child, "listen"))
	for _, token := range []string{`01`, `+1`, `1 1`} {
		reject(t, replace(t, example(t), `"version":1`, `"version":`+token))
	}
}

func setString(t testing.TB, group, name, value string) []byte {
	t.Helper()
	root, child := objectFixture(t, group)
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal("invalid test value")
	}
	child[name] = b
	return encode(t, root, child, group)
}

func TestScalarAndPathGrammar(t *testing.T) {
	for _, bad := range []string{"", "11111111111", "1111111111111", "11111111111a", "１１１１１１１１１１１１", "11111111111\x00"} {
		reject(t, setString(t, "", "account_id", bad))
	}
	admit(t, setString(t, "", "account_id", "000000000000"))
	reject(t, setString(t, "", "format", "aervium-durable-config-v2"))
	for _, good := range []string{"a", "a_0", strings.Repeat("a", 63)} {
		admit(t, setString(t, "database", "name", good))
	}
	for _, bad := range []string{"", "Aervium", "0a", "_a", "a-b", "a.b", "a b", "é", strings.Repeat("a", 64)} {
		reject(t, setString(t, "database", "name", bad))
	}
	pathFields := map[string][]string{"database": {"socket_dir", "data_dir"}, "paths": {"control_dir", "state_dir", "key_file", "backup_dir", "export_dir", "profile_dir"}}
	for group, names := range pathFields {
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				for _, bad := range []string{"", "/", "relative", "/a/", "/a//b", "/./a", "/a/../b", "/a/.", "/a/..", "/a\x00b", "/a b", "/a\\b", "/é", "/$HOME/a", "~/a", "/a:b", "/a\nb", "/" + strings.Repeat("a", 256)} {
					reject(t, setString(t, group, name, bad))
				}
				for _, good := range []string{"/Z_0.a-b", "/a/.hidden", "/a/..valid"} {
					if name == "key_file" {
						good += "/ring.json"
					}
					admit(t, setString(t, group, name, good))
				}
			})
		}
	}
	admit(t, setString(t, "database", "socket_dir", "/"+strings.Repeat("s", 79)))
	reject(t, setString(t, "database", "socket_dir", "/"+strings.Repeat("s", 80)))
	long := "/" + strings.Repeat("a", 255) + "/" + strings.Repeat("b", 255) + "/" + strings.Repeat("c", 255) + "/" + strings.Repeat("d", 254)
	if len(long) != 1023 {
		t.Fatal("incorrect boundary fixture")
	}
	admit(t, setString(t, "paths", "state_dir", long))
	reject(t, setString(t, "paths", "state_dir", long+"d"))
	admit(t, setString(t, "paths", "state_dir", "/"+strings.Repeat("x", 255)))
	reject(t, setString(t, "paths", "key_file", "/ring.json"))
}

func TestByteSyntaxAndSize(t *testing.T) {
	b := example(t)
	for _, bad := range [][]byte{nil, {}, []byte(`{}`), []byte(`[]`), []byte(`null`), append([]byte{0xef, 0xbb, 0xbf}, b...), append(bytes.Clone(b), b...), append(bytes.Clone(b), 'x'), replace(t, b, `aervium_lab`, string([]byte{0xff})), replace(t, b, `aervium_lab`, `\ud800`), replace(t, b, `aervium_lab`, `\udc00`), replace(t, b, `aervium_lab`, `\ud800\udc00`), replace(t, b, `aervium_lab`, `\uZZZZ`), replace(t, b, `aervium_lab`, `\u0061\ud800`), replace(t, b, `aervium_lab`, `\q`)} {
		reject(t, bad)
	}
	admit(t, replace(t, b, `aervium_lab`, `\u0061ervium_lab`))
	var reformatted bytes.Buffer
	if json.Indent(&reformatted, b, "", "  ") != nil {
		t.Fatal("invalid example syntax")
	}
	admit(t, reformatted.Bytes())
	pad := append(bytes.Clone(b), bytes.Repeat([]byte(" "), durableconfig.MaxBytes-len(b))...)
	admit(t, pad)
	reject(t, append(pad, ' '))
	reject(t, bytes.Repeat([]byte("{"), durableconfig.MaxBytes))
}

type hostileReader struct {
	count int
	fail  bool
}

func (r *hostileReader) Read(p []byte) (int, error) {
	if r.fail {
		return 0, errors.New("private reader diagnostic")
	}
	for i := range p {
		p[i] = ' '
	}
	r.count += len(p)
	return len(p), nil
}

func TestBoundedReader(t *testing.T) {
	r := &hostileReader{}
	c, err := durableconfig.Read(r)
	if c != nil || err != durableconfig.ErrConfig || r.count != durableconfig.MaxBytes+1 {
		t.Fatal("stream did not stop at size sentinel")
	}
	for _, r := range []io.Reader{nil, &hostileReader{fail: true}} {
		c, err := durableconfig.Read(r)
		if c != nil || err != durableconfig.ErrConfig {
			t.Fatal("reader rejection leaked partial values/error")
		}
	}
	c, err = durableconfig.Read(bytes.NewReader(example(t)))
	if c == nil || err != nil {
		t.Fatal("valid reader rejected")
	}
}

func TestEnvironment(t *testing.T) {
	for _, env := range [][]string{nil, {}, {"PATH=/synthetic", "HOME=/synthetic", "pguser=x", "XPGUSER=x", "OTHER=PGUSER"}} {
		if durableconfig.CheckEnvironment(env) != nil {
			t.Fatal("unrelated variable rejected")
		}
	}
	for _, name := range []string{"PG", "PGUSER", "PGHOST", "PGSERVICE", "PGPASSFILE", "PGPASSWORD", "PGPORT", "PGDATABASE", "PG_UNKNOWN"} {
		for _, suffix := range []string{"", "=", "=private-value"} {
			if durableconfig.CheckEnvironment([]string{"PATH=/synthetic", name + suffix}) != durableconfig.ErrEnvironment {
				t.Fatal("PG prefix admitted")
			}
		}
	}
}

func TestEveryTargetPair(t *testing.T) {
	fields := [8][2]string{{"paths", "control_dir"}, {"paths", "state_dir"}, {"paths", "key_file"}, {"database", "data_dir"}, {"database", "socket_dir"}, {"paths", "backup_dir"}, {"paths", "export_dir"}, {"paths", "profile_dir"}}
	for i := range fields {
		for j := i + 1; j < len(fields); j++ {
			for _, spellings := range [][2]string{{"/collision", "/collision"}, {"/collision", "/collision/child"}, {"/collision/child", "/collision"}, {"/collision", "/collision-old"}} {
				root, _ := objectFixture(t, "")
				for k, index := range []int{i, j} {
					group, name := fields[index][0], fields[index][1]
					var child map[string]json.RawMessage
					if json.Unmarshal(root[group], &child) != nil {
						t.Fatal("invalid test group")
					}
					path := spellings[k]
					if name == "key_file" {
						path += "/ring.json"
					}
					child[name], _ = json.Marshal(path)
					root[group], _ = json.Marshal(child)
				}
				b := encode(t, root, root, "")
				if spellings[1] == "/collision-old" {
					admit(t, b)
				} else {
					reject(t, b)
				}
			}
		}
	}
}

func FuzzConfig(f *testing.F) {
	f.Add(example(f))
	for _, b := range [][]byte{[]byte(`{}`), []byte(`{"owners":{"writer_uid":1}}`), []byte(`{"format":"\ud800"}`), []byte(`[[[[`), []byte{0xff}} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := durableconfig.Parse(b)
		if err != nil {
			if err != durableconfig.ErrConfig || c != nil {
				t.Fatal("non-fixed error/partial config")
			}
			return
		}
		if c == nil || len(b) < 1 || len(b) > durableconfig.MaxBytes {
			t.Fatal("unbounded admission")
		}
		stream, err := durableconfig.Read(bytes.NewReader(b))
		if err != nil {
			t.Fatal("stream differs from byte admission")
		}
		v, err := c.Values()
		other, otherErr := stream.Values()
		if err != nil || otherErr != nil || v != other {
			t.Fatal("unstable values")
		}
		// Independent semantic checks protect against parser/plan drift.
		if len(v.AccountID) != 12 || v.Owners.WriterUID == 0 || v.Database.Port == 0 || v.Listen.IAMPort < 1024 || v.Listen.STSPort < 1024 || v.Listen.IAMPort == v.Listen.STSPort {
			t.Fatal("invalid admitted bounds")
		}
		anchors, err := c.Targets()
		if err != nil {
			t.Fatal("admitted config lacks plan")
		}
		for i, a := range anchors {
			ac := strings.Split(a.Path, "/")[1:]
			if len(ac) == 0 {
				t.Fatal("empty anchor")
			}
			for _, b := range anchors[i+1:] {
				bc := strings.Split(b.Path, "/")[1:]
				n := min(len(ac), len(bc))
				if reflect.DeepEqual(ac[:n], bc[:n]) {
					t.Fatal("component ancestry admitted")
				}
			}
		}
		config, lock, err := c.ControlFiles()
		if err != nil || config != v.Paths.ControlDir+"/config-v1.json" || lock != v.Paths.ControlDir+"/environment.lock" {
			t.Fatal("invalid fixed filenames")
		}
	})
}
