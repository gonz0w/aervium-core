// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"strings"
	"testing"
)

func catalogPublicFixture() (string, string, Expectations) {
	replace := strings.NewReplacer("writer_test", "aervium", "migrator_test", "aervium_migrate", "postgres_test", "postgres")
	return replace.Replace(fixturePasswd), replace.Replace(fixtureGroups), Expectations{Writer: Account{"aervium", 101, 201}, Migrator: Account{"aervium_migrate", 102, 202}, Postgres: Account{"postgres", 103, 203}, OperatorGID: 301, SocketGID: 302}
}
func TestCatalogPlanPublicRootAndFixedPeers(t *testing.T) {
	passwd, groups, want := catalogPublicFixture()
	i, e := Parse([]byte(passwd), []byte(groups), []byte(fixtureNSS))
	if e != nil {
		t.Fatal(e)
	}
	p, e := i.CatalogPlan(want)
	if e != nil || p.expected != want {
		t.Fatal("catalog public policy rejected", e)
	}
	// root/toor alias is historical base inventory, never source/PID authority.
	if !strings.Contains(passwd, "toor:*:0:0:") {
		t.Fatal("root alias test absent")
	}
	for _, fault := range []string{"root-uid", "root-gid", "root-extra-group", "peer-extra-group", "peer-uid-alias", "private-member", "missing-pg-socket", "uid-root", "duplicate-uid", "wrong-primary", "wrong-name", "zero-common", "one-over-id"} {
		t.Run(fault, func(t *testing.T) {
			pw, gr, w := passwd, groups, want
			switch fault {
			case "root-uid":
				pw = strings.Replace(pw, "root:*:0:0:", "root:*:99:0:", 1)
			case "root-gid":
				pw = strings.Replace(pw, "root:*:0:0:", "root:*:0:99:", 1)
			case "root-extra-group":
				gr = strings.Replace(gr, "other:*:901:\n", "other:*:901:root\n", 1)
			case "peer-extra-group":
				gr = strings.Replace(gr, "other:*:901:\n", "other:*:901:aervium\n", 1)
			case "peer-uid-alias":
				pw += "alias:*:101:901:Alias:/var/empty:\n"
			case "private-member":
				gr = strings.Replace(gr, "writer_group:*:201:\n", "writer_group:*:201:unrelated\n", 1)
			case "missing-pg-socket":
				gr = strings.Replace(gr, "aervium,aervium_migrate,postgres", "aervium,aervium_migrate", 1)
			case "uid-root":
				w.Writer.UID = 0
			case "duplicate-uid":
				w.Writer.UID = w.Migrator.UID
			case "wrong-primary":
				w.Writer.PrimaryGID = 901
			case "wrong-name":
				w.Writer.Name = "writer_test"
			case "zero-common":
				w.SocketGID = 0
			case "one-over-id":
				w.Writer.UID = 2147483648
			}
			inv, e := Parse([]byte(pw), []byte(gr), []byte(fixtureNSS))
			if e != nil {
				t.Fatal("fault fixture grammar failed")
			}
			if p, e := inv.CatalogPlan(w); p != nil || e != ErrIdentity {
				t.Fatal("invalid catalog root/peer inventory admitted")
			}
		})
	}
}
