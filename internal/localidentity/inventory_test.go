// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

const fixturePasswd = "root:*:0:0:Root:/root:/bin/sh\ntoor:*:0:0:Alias:/root:\nwriter_test:*:101:201:Writer:/var/empty:/usr/sbin/nologin\nmigrator_test:*:102:202:Migrator:/var/empty:/usr/sbin/nologin\npostgres_test:*:103:203:Postgres:/var/empty:/usr/sbin/nologin\nunrelated:*:900:901:Other:/var/empty:/usr/sbin/nologin\n"
const fixtureGroups = "wheel:*:0:root\nwriter_group:*:201:\nmigrator_group:*:202:\npostgres_group:*:203:\noperators:*:301:writer_test,migrator_test\nsockets:*:302:writer_test,migrator_test,postgres_test\nother:*:901:\n"
const fixtureNSS = "# Synthetic local fixture\npasswd: files\ngroup: files\nhosts: files dns\n"
const fixtureConfig = `{"format":"aervium-durable-config","version":1,"account_id":"000000000001","owners":{"writer_uid":101,"migrator_uid":102,"postgres_uid":103,"operator_gid":301,"socket_gid":302},"database":{"name":"test_db","socket_dir":"/socket","port":5432,"data_dir":"/data"},"paths":{"control_dir":"/control","state_dir":"/state","key_file":"/keys/key-v1.json","backup_dir":"/backup","export_dir":"/export","profile_dir":"/profile"},"listen":{"iam_port":8443,"sts_port":8444}}`

func config(t testing.TB) *durableconfig.Config {
	t.Helper()
	c, err := durableconfig.Parse([]byte(fixtureConfig))
	if err != nil {
		t.Fatal("invalid synthetic config")
	}
	return c
}

func fixturePlan(t testing.TB) *Plan {
	t.Helper()
	i, err := Parse([]byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS))
	if err != nil {
		t.Fatal("invalid synthetic inventory")
	}
	p, err := i.Plan(config(t))
	if err != nil {
		t.Fatal("invalid synthetic policy")
	}
	return p
}

func TestInventoryPositive(t *testing.T) {
	p := fixturePlan(t)
	e, err := p.Expectations()
	if err != nil || e.Writer.Name != "writer_test" || e.Writer.UID != 101 || e.Writer.PrimaryGID != 201 ||
		e.Migrator.Name != "migrator_test" || e.Postgres.Name != "postgres_test" || e.OperatorGID != 301 || e.SocketGID != 302 {
		t.Fatal("wrong selected expectations")
	}
	for _, tc := range []struct{ name, passwd, groups, nss string }{
		{"comments", "# ignored\ttext\n\n" + fixturePasswd, "# ignored\n\n" + fixtureGroups, fixtureNSS},
		{"unicode-metadata", strings.ReplaceAll(fixturePasswd, ":Writer:", ":Writér:"), fixtureGroups, fixtureNSS},
		{"empty-metadata", strings.ReplaceAll(fixturePasswd, ":Writer:/var/empty:/usr/sbin/nologin", ":::"), fixtureGroups, fixtureNSS},
		{"unrelated-uid-alias", fixturePasswd + "alias_test:*:900:901:Alias:/var/empty:\n", fixtureGroups, fixtureNSS},
		{"unrelated-gid-alias", fixturePasswd, fixtureGroups + "alias_group:*:901:\n", fixtureNSS},
		{"private-explicit-redundancy", fixturePasswd, strings.ReplaceAll(fixtureGroups, "writer_group:*:201:\n", "writer_group:*:201:writer_test\n"), fixtureNSS},
		{"empty-group-password", fixturePasswd, strings.ReplaceAll(fixtureGroups, "other:*:", "other::"), fixtureNSS},
		{"nss-ascii-whitespace", fixturePasswd, fixtureGroups, " \t# note\n\tpasswd \t: \tfiles # note\ngroup: files\nhosts: dns files\n\t\n"},
		{"name-limit", strings.ReplaceAll(fixturePasswd, "unrelated:", strings.Repeat("a", 32)+":"), fixtureGroups, fixtureNSS},
		{"numeric-limit", strings.ReplaceAll(fixturePasswd, ":900:", ":2147483647:"), fixtureGroups, fixtureNSS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, err := Parse([]byte(tc.passwd), []byte(tc.groups), []byte(tc.nss))
			if err != nil {
				t.Fatal("positive inventory rejected")
			}
			if _, err := i.Plan(config(t)); err != nil {
				t.Fatal("positive policy rejected")
			}
		})
	}
}

func TestPublicRowRejections(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index int
		text  string
	}{
		{"passwd-missing", 0, "writer_test:*:101:201:Writer:/var/empty\n"},
		{"passwd-extra", 0, "writer_test:*:101:201:Writer:/var/empty:/bin/sh:extra\n"},
		{"passwd-hash", 0, strings.ReplaceAll(fixturePasswd, "writer_test:*:", "writer_test:hash:")},
		{"passwd-empty-password", 0, strings.ReplaceAll(fixturePasswd, "writer_test:*:", "writer_test::")},
		{"passwd-tab", 0, strings.ReplaceAll(fixturePasswd, ":Writer:", ":Writ\ter:")},
		{"passwd-duplicate-name", 0, fixturePasswd + "writer_test:*:901:901:Other::\n"},
		{"passwd-leading-space", 0, " " + fixturePasswd},
		{"passwd-whitespace-row", 0, fixturePasswd + " \n"},
		{"group-missing", 1, "other:*:901\n"},
		{"group-extra", 1, "other:*:901::extra\n"},
		{"group-hash", 1, strings.ReplaceAll(fixtureGroups, "other:*:", "other:hash:")},
		{"group-duplicate-name", 1, fixtureGroups + "other:*:902:\n"},
		{"group-duplicate-member", 1, strings.ReplaceAll(fixtureGroups, ":root\n", ":root,root\n")},
		{"group-dangling-member", 1, strings.ReplaceAll(fixtureGroups, ":root\n", ":unknown_test\n")},
		{"group-empty-member", 1, strings.ReplaceAll(fixtureGroups, ":root\n", ":root,\n")},
		{"group-leading-empty-member", 1, strings.ReplaceAll(fixtureGroups, ":root\n", ":,root\n")},
		{"group-space-member", 1, strings.ReplaceAll(fixtureGroups, ":root\n", ":root, toor\n")},
		{"group-tab", 1, strings.ReplaceAll(fixtureGroups, "other:*:", "other:\t:")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := [3][]byte{[]byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS)}
			b[tc.index] = []byte(tc.text)
			if i, err := Parse(b[0], b[1], b[2]); i != nil || err != ErrIdentity {
				t.Fatal("unsafe row admitted")
			}
		})
	}
	for _, name := range []string{"", "1numeric", "+compat", "-compat", "two words", "a/b", "a,b", "é", strings.Repeat("a", 33)} {
		for _, index := range []int{0, 1} {
			t.Run(fmt.Sprintf("name-%d-%q", index, name), func(t *testing.T) {
				b := [3]string{fixturePasswd, fixtureGroups, fixtureNSS}
				if index == 0 {
					b[0] = strings.ReplaceAll(b[0], "unrelated:", name+":")
				} else {
					b[1] = strings.ReplaceAll(b[1], "other:", name+":")
				}
				if i, err := Parse([]byte(b[0]), []byte(b[1]), []byte(b[2])); i != nil || err != ErrIdentity {
					t.Fatal("unsafe name admitted")
				}
			})
		}
	}
	for _, token := range []string{"", "00", "0900", "+1", "-1", "1.0", "1e2", " 1", "2147483648", "4294967295", "99999999999999999999"} {
		for _, field := range []string{"uid", "primary-gid", "group-gid"} {
			t.Run(field+"-"+token, func(t *testing.T) {
				u, g := fixturePasswd, fixtureGroups
				switch field {
				case "uid":
					u = strings.ReplaceAll(u, ":900:", ":"+token+":")
				case "primary-gid":
					u = strings.ReplaceAll(u, ":901:", ":"+token+":")
				case "group-gid":
					g = strings.ReplaceAll(g, ":901:", ":"+token+":")
				}
				if i, err := Parse([]byte(u), []byte(g), []byte(fixtureNSS)); i != nil || err != ErrIdentity {
					t.Fatal("unsafe integer admitted")
				}
			})
		}
	}
}

func TestNSSRejections(t *testing.T) {
	for _, text := range []string{
		"group: files\n", "passwd: files\n", fixtureNSS + "passwd: files\n", fixtureNSS + "hosts: files\n",
		"Passwd: files\ngroup: files\n", "passwd: files:files\ngroup: files\n", "passwd: \ngroup: files\n",
		"passwd: files dns\ngroup: files\n", "passwd: compat\ngroup: files\n", "passwd: files\ngroup: cache files\n",
		"passwd: files [SUCCESS=return]\ngroup: files\n", "passwd: files\\\ngroup: files\n", fixtureNSS + "hosts_other: ldap\n",
		fixtureNSS + "hosts_other: custom_module\n", "passwd: files\ngroup: files\nhosts: files\u00a0dns\n", fixtureNSS + "bad-name: files\n",
		fixtureNSS + "1bad: files\n", fixtureNSS + "broken\n", fixtureNSS + "hosts_other: FILES\n",
	} {
		if i, err := Parse([]byte(fixturePasswd), []byte(fixtureGroups), []byte(text)); i != nil || err != ErrIdentity {
			t.Fatal("unsafe NSS admitted")
		}
	}
}

func padded(text string, size int) []byte {
	b := []byte(text)
	for len(b) < size {
		n := min(size-len(b), MaxLineBytes)
		if n == 1 {
			b = append(b, '\n')
		} else {
			b = append(b, []byte("#"+strings.Repeat("x", n-2)+"\n")...)
		}
	}
	return b
}

func TestInventoryBounds(t *testing.T) {
	base := [3][]byte{[]byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS)}
	for index := range base {
		t.Run(fmt.Sprintf("file-%d", index), func(t *testing.T) {
			valid := base
			valid[index] = padded(string(base[index]), MaxBytes)
			if _, err := Parse(valid[0], valid[1], valid[2]); err != nil {
				t.Fatal("byte limit rejected")
			}
			valid = base
			valid[index] = append([]byte("#"+strings.Repeat("x", MaxLineBytes-2)+"\n"), base[index]...)
			if _, err := Parse(valid[0], valid[1], valid[2]); err != nil {
				t.Fatal("line limit rejected")
			}
			valid = base
			valid[index] = append(bytes.Clone(base[index]), bytes.Repeat([]byte("\n"), MaxLines-bytes.Count(base[index], []byte("\n")))...)
			if _, err := Parse(valid[0], valid[1], valid[2]); err != nil {
				t.Fatal("line count limit rejected")
			}
			for _, bad := range [][]byte{
				nil, {}, append(bytes.Clone(base[index]), 'x'), padded(string(base[index]), MaxBytes+1),
				append([]byte("#"+strings.Repeat("x", MaxLineBytes-1)+"\n"), base[index]...),
				append(bytes.Clone(valid[index]), '\n'), append([]byte{0xef, 0xbb, 0xbf}, base[index]...),
				append(bytes.Clone(base[index]), []byte("#\x00\n")...), append(bytes.Clone(base[index]), []byte("#\xff\n")...),
				append(bytes.Clone(base[index]), []byte("#\r\n")...), append(bytes.Clone(base[index]), []byte("#\x7f\n")...),
				append(bytes.Clone(base[index]), []byte("#\x1b\n")...),
			} {
				b := base
				b[index] = bad
				if i, err := Parse(b[0], b[1], b[2]); i != nil || err != ErrIdentity {
					t.Fatal("unsafe bounds admitted")
				}
			}
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("private synthetic reader diagnostic")
}

type countedReader struct {
	r io.Reader
	n int
}

func (r *countedReader) Read(b []byte) (int, error) { n, err := r.r.Read(b); r.n += n; return n, err }

func TestReadBoundsAndErrors(t *testing.T) {
	if _, err := Read(strings.NewReader(fixturePasswd), strings.NewReader(fixtureGroups), strings.NewReader(fixtureNSS)); err != nil {
		t.Fatal("valid stream rejected")
	}
	for j := range 3 {
		for _, bad := range []io.Reader{nil, failingReader{}, io.MultiReader(strings.NewReader(fixturePasswd), failingReader{})} {
			r := [3]io.Reader{strings.NewReader(fixturePasswd), strings.NewReader(fixtureGroups), strings.NewReader(fixtureNSS)}
			r[j] = bad
			if i, err := Read(r[0], r[1], r[2]); i != nil || err != ErrIdentity || strings.Contains(err.Error(), "private") {
				t.Fatal("reader error exposed or admitted")
			}
		}
		r := [3]io.Reader{strings.NewReader(fixturePasswd), strings.NewReader(fixtureGroups), strings.NewReader(fixtureNSS)}
		c := &countedReader{r: strings.NewReader(strings.Repeat("x", MaxBytes+100))}
		r[j] = c
		if i, err := Read(r[0], r[1], r[2]); i != nil || err != ErrIdentity || c.n != MaxBytes+1 {
			t.Fatal("unbounded reader")
		}
	}
}

func TestNoPartialOrManufacturedPlan(t *testing.T) {
	for _, i := range []*Inventory{nil, {}} {
		if p, err := i.Plan(config(t)); p != nil || err != ErrIdentity {
			t.Fatal("invalid inventory admitted")
		}
	}
	i, _ := Parse([]byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS))
	for _, c := range []*durableconfig.Config{nil, {}} {
		if p, err := i.Plan(c); p != nil || err != ErrIdentity {
			t.Fatal("invalid config admitted")
		}
	}
	for _, p := range []*Plan{nil, {}} {
		if e, err := p.Expectations(); e != (Expectations{}) || err != ErrIdentity {
			t.Fatal("invalid plan exposed")
		}
		if p.CheckWriter(Credentials{}, Credentials{}) != ErrIdentity || p.CheckMigrator(Credentials{}, Credentials{}) != ErrIdentity || p.CheckObservations(Observations{}) != ErrIdentity {
			t.Fatal("invalid plan accepted")
		}
	}
	b, g, n := []byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS)
	i, _ = Parse(b, g, n)
	clear(b)
	clear(g)
	clear(n)
	p, err := i.Plan(config(t))
	if err != nil {
		t.Fatal("caller bytes mutated inventory")
	}
	e, _ := p.Expectations()
	e.Writer.Name = "edited"
	e.Writer.UID = 0
	e.OperatorGID = 0
	fresh, _ := p.Expectations()
	if fresh.Writer.Name != "writer_test" || fresh.Writer.UID != 101 || fresh.OperatorGID != 301 {
		t.Fatal("caller mutated plan")
	}
	// Whole-value assignment is legal even with private fields. Replacing the
	// caller's Inventory must not change the plan's original complete/keyed
	// comparisons or invalidate its snapshot.
	replacement, err := Parse([]byte(strings.ReplaceAll(fixturePasswd, ":Other:", ":Changed:")), []byte(fixtureGroups), []byte(fixtureNSS))
	if err != nil {
		t.Fatal("replacement fixture rejected")
	}
	*i = *replacement
	if p.CheckObservations(fixtureObservations()) != nil {
		t.Fatal("whole inventory assignment changed plan")
	}
	*i = Inventory{}
	if p.CheckObservations(fixtureObservations()) != nil {
		t.Fatal("zero inventory assignment changed plan")
	}
	for _, v := range []any{i, p, fresh, fresh.Writer, Credentials{Groups: []uint32{301}}, Observations{Passwd: []byte("private synthetic sentinel")}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			s := fmt.Sprintf(format, v)
			if !strings.Contains(s, "redacted") || strings.Contains(s, "writer_test") || strings.Contains(s, "sentinel") {
				t.Fatal("ordinary diagnostics exposed input")
			}
		}
	}
}
