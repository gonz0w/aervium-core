// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"slices"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

func TestMembershipAndAliasRejections(t *testing.T) {
	for _, tc := range []struct{ name, passwd, groups string }{
		{"hidden-operator-primary", strings.ReplaceAll(fixturePasswd, ":900:901:", ":900:301:"), fixtureGroups},
		{"hidden-socket-primary", strings.ReplaceAll(fixturePasswd, ":900:901:", ":900:302:"), fixtureGroups},
		{"hidden-private-primary", strings.ReplaceAll(fixturePasswd, ":900:901:", ":900:201:"), fixtureGroups},
		{"shared-private-primary", strings.ReplaceAll(fixturePasswd, ":102:202:", ":102:201:"), fixtureGroups},
		{"operator-primary", strings.ReplaceAll(fixturePasswd, ":101:201:", ":101:301:"), fixtureGroups},
		{"zero-primary", strings.ReplaceAll(fixturePasswd, ":101:201:", ":101:0:"), fixtureGroups},
		{"missing-private-group", fixturePasswd, strings.ReplaceAll(fixtureGroups, "writer_group:*:201:\n", "")},
		{"private-extra-member", fixturePasswd, strings.ReplaceAll(fixtureGroups, "writer_group:*:201:\n", "writer_group:*:201:unrelated\n")},
		{"private-wrong-member", fixturePasswd, strings.ReplaceAll(fixtureGroups, "writer_group:*:201:\n", "writer_group:*:201:migrator_test\n")},
		{"operator-postgres", fixturePasswd, strings.ReplaceAll(fixtureGroups, "operators:*:301:writer_test,migrator_test\n", "operators:*:301:writer_test,migrator_test,postgres_test\n")},
		{"operator-unrelated", fixturePasswd, strings.ReplaceAll(fixtureGroups, "operators:*:301:writer_test,migrator_test\n", "operators:*:301:writer_test,migrator_test,unrelated\n")},
		{"operator-root", fixturePasswd, strings.ReplaceAll(fixtureGroups, "operators:*:301:writer_test,migrator_test\n", "operators:*:301:writer_test,migrator_test,root\n")},
		{"socket-unrelated", fixturePasswd, strings.ReplaceAll(fixtureGroups, "sockets:*:302:writer_test,migrator_test,postgres_test\n", "sockets:*:302:writer_test,migrator_test,postgres_test,unrelated\n")},
		{"operator-missing-writer", fixturePasswd, strings.ReplaceAll(fixtureGroups, "operators:*:301:writer_test,migrator_test\n", "operators:*:301:migrator_test\n")},
		{"socket-missing-postgres", fixturePasswd, strings.ReplaceAll(fixtureGroups, "sockets:*:302:writer_test,migrator_test,postgres_test\n", "sockets:*:302:writer_test,migrator_test\n")},
		{"missing-writer-uid", strings.ReplaceAll(fixturePasswd, ":101:201:", ":104:201:"), fixtureGroups},
		{"missing-operator-gid", fixturePasswd, strings.ReplaceAll(fixtureGroups, ":301:", ":304:")},
		{"missing-socket-gid", fixturePasswd, strings.ReplaceAll(fixtureGroups, ":302:", ":304:")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, err := Parse([]byte(tc.passwd), []byte(tc.groups), []byte(fixtureNSS))
			if err != nil {
				t.Fatal("policy fixture failed grammar before comparison")
			}
			if p, err := i.Plan(config(t)); p != nil || err != ErrIdentity {
				t.Fatal("unsafe membership admitted")
			}
		})
	}
	for _, tc := range []struct{ name, row string }{
		{"writer-uid-alias", "alias_test:*:101:901:Alias::\n"},
		{"migrator-uid-alias", "alias_test:*:102:901:Alias::\n"},
		{"postgres-uid-alias", "alias_test:*:103:901:Alias::\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, err := Parse([]byte(fixturePasswd+tc.row), []byte(fixtureGroups), []byte(fixtureNSS))
			if err != nil {
				t.Fatal("alias fixture grammar")
			}
			if p, err := i.Plan(config(t)); p != nil || err != ErrIdentity {
				t.Fatal("UID alias admitted")
			}
		})
	}
	for _, gid := range []string{"201", "202", "203", "301", "302"} {
		t.Run("gid-alias-"+gid, func(t *testing.T) {
			i, err := Parse([]byte(fixturePasswd), []byte(fixtureGroups+"alias_group:*:"+gid+":\n"), []byte(fixtureNSS))
			if err != nil {
				t.Fatal("alias fixture grammar")
			}
			if p, err := i.Plan(config(t)); p != nil || err != ErrIdentity {
				t.Fatal("GID alias admitted")
			}
		})
	}
	for _, name := range []string{"writer_test", "migrator_test", "postgres_test"} {
		for _, group := range []string{"wheel:*:0:root\n", "other:*:901:\n"} {
			t.Run("extra-group-"+name+"-"+group[:5], func(t *testing.T) {
				replacement := strings.TrimSuffix(group, "\n")
				if strings.HasSuffix(replacement, ":") {
					replacement += name
				} else {
					replacement += "," + name
				}
				i, err := Parse([]byte(fixturePasswd), []byte(strings.ReplaceAll(fixtureGroups, group, replacement+"\n")), []byte(fixtureNSS))
				if err != nil {
					t.Fatal("extra-group fixture grammar")
				}
				if p, err := i.Plan(config(t)); p != nil || err != ErrIdentity {
					t.Fatal("extra installed group admitted")
				}
			})
		}
	}
	// The selected values must originate in a parsed Config, not a standalone
	// Owners struct; valid changed expectations still have to match inventory.
	c, err := durableconfig.Parse([]byte(strings.ReplaceAll(fixtureConfig, "\"writer_uid\":101", "\"writer_uid\":401")))
	if err != nil {
		t.Fatal("config fixture grammar")
	}
	if p, err := fixturePlan(t).inventory.Plan(c); p != nil || err != ErrIdentity {
		t.Fatal("config expectation mismatch admitted")
	}
}

func writerCredentials() Credentials {
	return Credentials{RealUID: 101, EffectiveUID: 101, SavedUID: 101, RealGID: 201, EffectiveGID: 201, SavedGID: 201, Groups: []uint32{301, 302}}
}

func TestSelectedIDBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, passwd, groups, cfg string
		uid, gid, socket          uint32
	}{
		{"maximum-uid", strings.ReplaceAll(fixturePasswd, ":101:201:", ":2147483647:201:"), fixtureGroups, strings.ReplaceAll(fixtureConfig, "\"writer_uid\":101", "\"writer_uid\":2147483647"), 2147483647, 201, 302},
		{"uid-gid-overlap", strings.ReplaceAll(fixturePasswd, ":101:201:", ":201:201:"), fixtureGroups, strings.ReplaceAll(fixtureConfig, "\"writer_uid\":101", "\"writer_uid\":201"), 201, 201, 302},
		{"maximum-private-gid", strings.ReplaceAll(fixturePasswd, ":101:201:", ":101:2147483647:"), strings.ReplaceAll(fixtureGroups, ":201:", ":2147483647:"), fixtureConfig, 101, 2147483647, 302},
		{"maximum-socket-gid", fixturePasswd, strings.ReplaceAll(fixtureGroups, ":302:", ":2147483647:"), strings.ReplaceAll(fixtureConfig, "\"socket_gid\":302", "\"socket_gid\":2147483647"), 101, 201, 2147483647},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := durableconfig.Parse([]byte(tc.cfg))
			if err != nil {
				t.Fatal("config boundary rejected")
			}
			i, err := Parse([]byte(tc.passwd), []byte(tc.groups), []byte(fixtureNSS))
			if err != nil {
				t.Fatal("inventory boundary rejected")
			}
			p, err := i.Plan(c)
			if err != nil {
				t.Fatal("policy boundary rejected")
			}
			credentials := Credentials{RealUID: tc.uid, EffectiveUID: tc.uid, SavedUID: tc.uid, RealGID: tc.gid, EffectiveGID: tc.gid, SavedGID: tc.gid, Groups: []uint32{301, tc.socket}}
			if p.CheckWriter(credentials, credentials) != nil {
				t.Fatal("credentials boundary rejected")
			}
		})
	}
}
func migratorCredentials() Credentials {
	return Credentials{RealUID: 102, EffectiveUID: 102, SavedUID: 102, RealGID: 202, EffectiveGID: 202, SavedGID: 202, Groups: []uint32{301, 302}}
}

func TestSuppliedCredentials(t *testing.T) {
	p := fixturePlan(t)
	w, m := writerCredentials(), migratorCredentials()
	if p.CheckWriter(w, w) != nil || p.CheckMigrator(m, m) != nil {
		t.Fatal("positive credentials rejected")
	}
	after := w
	after.Groups = []uint32{302, 201, 301, 301}
	if p.CheckWriter(w, after) != nil {
		t.Fatal("normalized group set rejected")
	}
	if p.CheckWriter(m, m) != ErrIdentity || p.CheckMigrator(w, w) != ErrIdentity {
		t.Fatal("role switch admitted")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Credentials)
	}{
		{"real-uid-root", func(c *Credentials) { c.RealUID = 0 }},
		{"effective-uid-root", func(c *Credentials) { c.EffectiveUID = 0 }},
		{"saved-uid-root", func(c *Credentials) { c.SavedUID = 0 }},
		{"real-uid-wrong", func(c *Credentials) { c.RealUID = 900 }},
		{"effective-uid-wrong", func(c *Credentials) { c.EffectiveUID = 900 }},
		{"saved-uid-wrong", func(c *Credentials) { c.SavedUID = 900 }},
		{"real-gid-root", func(c *Credentials) { c.RealGID = 0 }},
		{"effective-gid-root", func(c *Credentials) { c.EffectiveGID = 0 }},
		{"saved-gid-root", func(c *Credentials) { c.SavedGID = 0 }},
		{"real-gid-wrong", func(c *Credentials) { c.RealGID = 901 }},
		{"effective-gid-wrong", func(c *Credentials) { c.EffectiveGID = 901 }},
		{"saved-gid-wrong", func(c *Credentials) { c.SavedGID = 901 }},
		{"tainted", func(c *Credentials) { c.Tainted = true }},
		{"missing-operator", func(c *Credentials) { c.Groups = []uint32{302} }},
		{"missing-socket", func(c *Credentials) { c.Groups = []uint32{301} }},
		{"missing-both", func(c *Credentials) { c.Groups = nil }},
		{"extra-root", func(c *Credentials) { c.Groups = append(c.Groups, 0) }},
		{"extra-group", func(c *Credentials) { c.Groups = append(c.Groups, 901) }},
		{"out-of-range", func(c *Credentials) { c.Groups = append(c.Groups, 2147483648) }},
		{"oversized-snapshot", func(c *Credentials) { c.Groups = make([]uint32, MaxLines+1) }},
	} {
		for _, role := range []struct {
			name  string
			c     Credentials
			check func(Credentials, Credentials) error
		}{{"writer", w, p.CheckWriter}, {"migrator", m, p.CheckMigrator}} {
			t.Run(role.name+"-"+tc.name, func(t *testing.T) {
				bad := role.c
				bad.Groups = slices.Clone(bad.Groups)
				tc.mutate(&bad)
				if role.check(bad, role.c) != ErrIdentity || role.check(role.c, bad) != ErrIdentity {
					t.Fatal("unsafe before/after credentials admitted")
				}
			})
		}
	}
}
