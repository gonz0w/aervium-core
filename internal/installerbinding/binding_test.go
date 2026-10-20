// SPDX-License-Identifier: BSD-3-Clause
package installerbinding_test

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/installerbinding"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

func config(t *testing.T, database string) *durableconfig.Config {
	t.Helper()
	b, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("aervium_lab"), []byte(database))
	c, err := durableconfig.Parse(b)
	if err != nil {
		t.Fatal("synthetic config refused")
	}
	return c
}

func plan(t *testing.T) *installerbinding.Plan {
	t.Helper()
	p, err := installerbinding.New(config(t, "aervium_lab"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func sample() (installerbinding.Provenance, installerbinding.Observation) {
	node := func(kind installerbinding.Kind, inode uint64, mode uint16, gid uint32) installerbinding.Node {
		return installerbinding.Node{Device: 3, Inode: inode, UID: 770, GID: gid, Kind: kind, Mode: mode, Links: 1}
	}
	p := installerbinding.Provenance{
		SocketDirectory:  node(installerbinding.Directory, 10, 0750, 20004),
		Socket:           node(installerbinding.Socket, 11, 0770, 20004),
		DataDirectory:    node(installerbinding.Directory, 20, 0700, 770),
		Postmaster:       installerbinding.Process{PID: 49152, UID: 770, GID: 770, Start: 77},
		SystemIdentifier: 88776655,
		HBA:              installerbinding.Source{Node: node(installerbinding.Regular, 21, 0600, 770), SHA256: [32]byte{1}, Line: 3, Record: "local \"aervium_lab\" \"postgres\" peer map=aervium_installer_v1\n"},
		Ident:            installerbinding.Source{Node: node(installerbinding.Regular, 22, 0600, 770), SHA256: [32]byte{2}, Line: 4, Record: "aervium_installer_v1 root postgres\n"},
	}
	o := installerbinding.Observation{
		Before: localidentity.Credentials{Groups: []uint32{0, 6}},
		After:  localidentity.Credentials{Groups: []uint32{0, 6}},
		Native: p, PeerUID: 770, ListenerPID: 49152,
		SQL: installerbinding.Session{AuthenticatedIdentity: "peer:root", SessionUser: "postgres", CurrentUser: "postgres", Superuser: true, CanLogin: true,
			Database: "aervium_lab", DatabaseOwner: "postgres", DataDirectory: "/var/db/aervium-pg", SocketDirectory: "/var/run/aervium-pg", Port: 55432,
			HBAFile: "/var/db/aervium-pg/pg_hba.conf", IdentFile: "/var/db/aervium-pg/pg_ident.conf", SystemIdentifier: 88776655},
	}
	return p, o
}

func TestFixedRouteAndLiteralHBADatabase(t *testing.T) {
	for _, database := range []string{"aervium_lab", "all", "sameuser", "samerole", "replication"} {
		t.Run(database, func(t *testing.T) {
			c := config(t, database)
			p, err := installerbinding.New(c, []string{"PATH=/usr/bin:/bin"})
			if err != nil {
				t.Fatal(err)
			}
			r, err := p.Route()
			if err != nil || r.Network != "unix" || r.Address != "/var/run/aervium-pg/.s.PGSQL.55432" || r.Database != database || r.Port != 55432 || r.User != "postgres" ||
				r.DataDirectory != "/var/db/aervium-pg" || r.HBAFile != "/var/db/aervium-pg/pg_hba.conf" || r.IdentFile != "/var/db/aervium-pg/pg_ident.conf" ||
				r.HBARule != "local \""+database+"\" \"postgres\" peer map=aervium_installer_v1\n" || r.IdentRule != "aervium_installer_v1 root postgres\n" {
				t.Fatal("fixed literal route changed")
			}
			// Detached route/config edits cannot change the retained expectation.
			r.User, r.Address = "aervium_runtime", "tcp://example.invalid"
			*c = *config(t, "another_database")
			again, _ := p.Route()
			if again.User != "postgres" || again.Address != "/var/run/aervium-pg/.s.PGSQL.55432" || again.Database != database {
				t.Fatal("detached edits changed the plan")
			}
		})
	}
}

func TestMissingConfigAndInheritedRoutingRefuse(t *testing.T) {
	for _, c := range []*durableconfig.Config{nil, {}} {
		if p, err := installerbinding.New(c, nil); p != nil || err != installerbinding.ErrBinding {
			t.Fatal("missing config accepted")
		}
	}
	for _, name := range []string{"PGHOST", "PGPORT", "PGUSER", "PGDATABASE", "PGSERVICE", "PGPASSFILE", "PGPASSWORD", "PGunknown", "PG"} {
		if p, err := installerbinding.New(config(t, "aervium_lab"), []string{name + "=PRIVATE-SENTINEL"}); p != nil || err != installerbinding.ErrBinding {
			t.Fatal("inherited PG routing accepted")
		}
	}
	expected, observed := sample()
	for _, p := range []*installerbinding.Plan{nil, {}} {
		if _, err := p.Route(); err != installerbinding.ErrBinding || p.Compare(expected, observed) != installerbinding.ErrBinding {
			t.Fatal("missing plan accepted")
		}
	}
}

func TestRootAndIndependentProvenanceRefusals(t *testing.T) {
	p := plan(t)
	expected, observed := sample()
	if p.Compare(expected, observed) != nil {
		t.Fatal("complete independent synthetic baseline refused")
	}
	mutations := []struct {
		name   string
		change func(*installerbinding.Provenance, *installerbinding.Observation)
	}{
		{"missing-provenance", func(e *installerbinding.Provenance, _ *installerbinding.Observation) {
			*e = installerbinding.Provenance{}
		}},
		{"missing-observation", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			*o = installerbinding.Observation{}
		}},
		{"missing-admin", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.SQL.SessionUser = "" }},
		{"wrong-admin", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.SessionUser = "aervium_runtime"
		}},
		{"role-switch", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.CurrentUser = "aervium_migrator"
		}},
		{"not-admin", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.SQL.Superuser = false }},
		{"no-login", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.SQL.CanLogin = false }},
		{"wrong-owner", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.DatabaseOwner = "someone_else"
		}},
		{"wrong-auth-method", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.AuthenticatedIdentity = "trust:root"
		}},
		{"wrong-auth-name", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.AuthenticatedIdentity = "peer:toor"
		}},
		{"wrong-database", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.Database = "another_database"
		}},
		{"wrong-socket-directory", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.SocketDirectory += ",/tmp"
		}},
		{"wrong-port", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.SQL.Port++ }},
		{"wrong-pgdata", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.DataDirectory += "-replacement"
		}},
		{"alternate-hba", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.HBAFile = "/tmp/pg_hba.conf"
		}},
		{"alternate-ident", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.SQL.IdentFile = "/tmp/pg_ident.conf"
		}},
		{"sql-cluster-disagrees", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.SQL.SystemIdentifier++ }},
		{"native-cluster-disagrees", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.Native.SystemIdentifier++ }},
		{"socket-replaced", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.Native.Socket.Inode++ }},
		{"socket-directory-replaced", func(_ *installerbinding.Provenance, o *installerbinding.Observation) {
			o.Native.SocketDirectory.Inode++
		}},
		{"data-directory-replaced", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.Native.DataDirectory.Device++ }},
		{"cached-pid-with-reused-process", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.Native.Postmaster.Start++ }},
		{"missing-process-start", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.Postmaster.Start = 0 }},
		{"missing-cluster", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.SystemIdentifier = 0 }},
		{"wrong-kernel-peer", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.PeerUID = 0 }},
		{"wrong-listener", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.ListenerPID++ }},
		{"auth-source-replaced", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.Native.HBA.Node.Inode++ }},
		{"auth-source-mutated", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.Native.Ident.SHA256[31]++ }},
		{"hba-order-changed", func(_ *installerbinding.Provenance, o *installerbinding.Observation) { o.Native.HBA.Line++ }},
		{"missing-hash", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.HBA.SHA256 = [32]byte{} }},
		{"unscoped-hba", func(e *installerbinding.Provenance, _ *installerbinding.Observation) {
			e.HBA.Record = "local all postgres peer map=aervium_installer_v1\n"
		}},
		{"wrong-map", func(e *installerbinding.Provenance, _ *installerbinding.Observation) {
			e.Ident.Record = "aervium_installer_v1 toor postgres\n"
		}},
		{"auth-file-alias", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.Ident.Node = e.HBA.Node }},
		{"writable-socket-directory", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.SocketDirectory.Mode = 0770 }},
		{"wrong-postgres-owner", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.DataDirectory.UID++ }},
		{"linked-auth-file", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.HBA.Node.Links++ }},
		{"missing-inode", func(e *installerbinding.Provenance, _ *installerbinding.Observation) { e.Socket.Inode = 0 }},
		{"wrong-kind", func(e *installerbinding.Provenance, _ *installerbinding.Observation) {
			e.Socket.Kind = installerbinding.Regular
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			e, o := sample()
			tc.change(&e, &o)
			if p.Compare(e, o) != installerbinding.ErrBinding {
				t.Fatal("missing or mismatched identity/provenance accepted")
			}
		})
	}
	// SQL's complete correct claims cannot excuse independently wrong provenance.
	for _, both := range []bool{false, true} {
		e, o := sample()
		o.Native.Socket.UID = 0
		if both {
			e.Socket.UID = 0
		}
		if p.Compare(e, o) != installerbinding.ErrBinding {
			t.Fatal("SQL claims replaced native custody")
		}
	}
	foreign, _ := installerbinding.New(config(t, "another_database"), nil)
	if foreign.Compare(expected, observed) != installerbinding.ErrBinding {
		t.Fatal("foreign plan accepted old observations")
	}
}

func TestOriginalRootCredentialsRemainExact(t *testing.T) {
	p := plan(t)
	for _, after := range []bool{false, true} {
		for _, name := range []string{"real-uid", "effective-uid", "saved-uid", "real-gid", "effective-gid", "saved-gid", "taint", "changed-groups", "missing-groups", "duplicate-groups", "unordered-groups", "oversized-groups", "invalid-gid"} {
			t.Run(fmt.Sprintf("after-%t/%s", after, name), func(t *testing.T) {
				e, o := sample()
				c := &o.Before
				if after {
					c = &o.After
				}
				switch name {
				case "real-uid":
					c.RealUID = 1
				case "effective-uid":
					c.EffectiveUID = 1
				case "saved-uid":
					c.SavedUID = 1
				case "real-gid":
					c.RealGID = 1
				case "effective-gid":
					c.EffectiveGID = 1
				case "saved-gid":
					c.SavedGID = 1
				case "taint":
					c.Tainted = true
				case "changed-groups":
					c.Groups = []uint32{0, 7}
				case "missing-groups":
					c.Groups = nil
				case "duplicate-groups":
					c.Groups = []uint32{0, 6, 6}
				case "unordered-groups":
					c.Groups = []uint32{6, 0}
				case "oversized-groups":
					c.Groups = make([]uint32, localidentity.MaxLines+1)
				case "invalid-gid":
					c.Groups = []uint32{0, 2147483648}
				}
				if p.Compare(e, o) != installerbinding.ErrBinding {
					t.Fatal("changed or non-root entry accepted")
				}
			})
		}
	}
}

func TestMetadataFormattingDoesNotDiscloseBinding(t *testing.T) {
	p := plan(t)
	r, _ := p.Route()
	e, o := sample()
	for _, item := range []any{p, r, e, e.Socket, e.Postmaster, e.HBA, o, o.SQL} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			s := fmt.Sprintf(format, item)
			if !strings.Contains(s, "redacted") || strings.Contains(s, "postgres") || strings.Contains(s, "/var/") || strings.Contains(s, "88776655") {
				t.Fatal("binding metadata disclosure")
			}
		}
	}
}

func TestDerivedAuthenticationPathsRespectNativeLimit(t *testing.T) {
	for _, size := range []int{1009, 1010, 1023} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			path := "/data"
			for len(path)+202 <= size {
				path += "/" + strings.Repeat("x", 200)
			}
			path += "/" + strings.Repeat("y", size-len(path)-1)
			b, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
			if err != nil {
				t.Fatal(err)
			}
			c, err := durableconfig.Parse(bytes.ReplaceAll(b, []byte("/var/db/aervium-pg"), []byte(path)))
			if err != nil {
				t.Fatal("valid config path refused before derived-path comparison")
			}
			p, err := installerbinding.New(c, nil)
			if size > 1009 {
				if p != nil || err != installerbinding.ErrBinding {
					t.Fatal("over-limit derived authentication path accepted")
				}
				return
			}
			if err != nil {
				t.Fatal("inclusive native path boundary refused")
			}
			r, err := p.Route()
			if err != nil || len(r.IdentFile) != 1023 || len(r.HBAFile) > 1023 {
				t.Fatal("derived path boundary changed")
			}
		})
	}
}

func TestProvenanceNodesRemainPairwiseDistinct(t *testing.T) {
	p := plan(t)
	for i := 0; i < 5; i++ {
		for j := 0; j < i; j++ {
			t.Run(fmt.Sprintf("%d-%d", i, j), func(t *testing.T) {
				e, o := sample()
				nodes := []*installerbinding.Node{&e.SocketDirectory, &e.Socket, &e.DataDirectory, &e.HBA.Node, &e.Ident.Node}
				nodes[i].Device, nodes[i].Inode = nodes[j].Device, nodes[j].Inode
				// Agreement cannot legitimize contradictory identities/kinds/modes.
				o.Native = e
				if p.Compare(e, o) != installerbinding.ErrBinding {
					t.Fatal("both-sides source alias accepted")
				}
			})
		}
	}
}
