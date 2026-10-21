// SPDX-License-Identifier: BSD-3-Clause
package installerbinding_test

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/installerbinding"
)

func authenticationFixture(t *testing.T) (*installerbinding.Plan, installerbinding.Provenance, []byte, []byte) {
	t.Helper()
	p := plan(t)
	e, _ := sample()
	hba := []byte("# hba\n\n" + e.HBA.Record + "local aervium_lab aervium_writer peer map=runtime\nlocal other postgres peer map=other\n")
	ident := []byte("# ident\n# literal maps\n\n" + e.Ident.Record + "runtime aervium_writer aervium_writer\nother local_admin postgres\n")
	e.HBA.SHA256, e.Ident.SHA256 = sha256.Sum256(hba), sha256.Sum256(ident)
	return p, e, hba, ident
}

func TestAuthenticationSourcesBindCompleteBytesAndPositions(t *testing.T) {
	p, e, hba, ident := authenticationFixture(t)
	beforeHBA, beforeIdent := bytes.Clone(hba), bytes.Clone(ident)
	if p.CheckAuthenticationSources(e, hba, ident) != nil {
		t.Fatal("literal installer/runtime/migrator-compatible source refused")
	}
	if !bytes.Equal(hba, beforeHBA) || !bytes.Equal(ident, beforeIdent) {
		t.Fatal("caller buffers changed")
	}
	// Derived byte checks compose with native/SQL metadata comparison; neither
	// comparison grants source custody or permission to open a connection.
	_, observed := sample()
	observed.Native = e
	if p.Compare(e, observed) != nil {
		t.Fatal("byte-pinned synthetic provenance refused")
	}
	for _, which := range []string{"hba", "ident"} {
		t.Run(which, func(t *testing.T) {
			h, i := bytes.Clone(hba), bytes.Clone(ident)
			if which == "hba" {
				h[2] = 'H' // same-size comment-only edit
			} else {
				i[2] = 'I'
			}
			if p.CheckAuthenticationSources(e, h, i) != installerbinding.ErrBinding {
				t.Fatal("complete source digest not checked")
			}
		})
	}
	for _, change := range []func(*installerbinding.Provenance){
		func(v *installerbinding.Provenance) { v.HBA.Line++ },
		func(v *installerbinding.Provenance) { v.Ident.Line-- },
		func(v *installerbinding.Provenance) { v.HBA.Record = "" },
		func(v *installerbinding.Provenance) { v.Ident.SHA256 = [32]byte{} },
		func(v *installerbinding.Provenance) { v.HBA.Node = v.Ident.Node },
	} {
		v := e
		change(&v)
		if p.CheckAuthenticationSources(v, hba, ident) != installerbinding.ErrBinding {
			t.Fatal("missing or mismatched expected provenance accepted")
		}
	}
	for _, missing := range []*installerbinding.Plan{nil, {}} {
		if missing.CheckAuthenticationSources(e, hba, ident) != installerbinding.ErrBinding {
			t.Fatal("missing plan accepted")
		}
	}
}

func TestAuthenticationSourceSyntaxRefusals(t *testing.T) {
	p, baseline, hba, ident := authenticationFixture(t)
	badHBA := []string{
		baseline.HBA.Record,
		"local all postgres peer map=other\n", "local sameuser postgres peer map=other\n",
		"local samerole postgres peer map=other\n", "local samegroup postgres peer map=other\n",
		"local replication postgres peer map=other\n", "local aervium_lab all peer map=other\n",
		"local aervium_lab postgres peer map=other\n", "local \"aervium_lab\" \"postgres\" peer map=other\n",
		"local other writer peer map=aervium_installer_v1\n",
		"local aervium_lab +admin peer map=other\n", "local aervium_lab /postgres peer map=other\n",
		"local aervium_lab writer,postgres peer map=other\n", "local @databases writer peer map=other\n",
		"local other postgres trust\n", "local other postgres peer map=other clientcert=verify-full\n",
		"host other writer 127.0.0.1/32 trust\n", "include other\n", "include_if_exists other\n", "include_dir other\n",
		"local other postgres peer map=\"other\"\n", "local \"other db\" writer peer map=other\n",
		"# comment\\\n", "# comment\r\n", "# \x00\n", "# \x7f\n", "# \xc3\xa9\n", "\v\n",
		"local other postgres peer map=other # inline\n", "local \"other\"tail writer peer map=other\n",
	}
	badIdent := []string{
		baseline.Ident.Record, "aervium_installer_v1 other postgres\n", "aervium_installer_v1 root other\n",
		"other root all\n", "other root +admins\n", "other /root postgres\n", "other root /postgres\n",
		"include other third\n", "include_if_exists other third\n", "include_dir other third\n",
		"include other\n", "other \"root\" postgres\n", "other root postgres extra\n",
		"# comment\\\n", "# \xff\n", "# \r\n", "# \x00\n", "other root postgres # inline\n",
	}
	for kind, cases := range map[string][]string{"hba": badHBA, "ident": badIdent} {
		for n, extra := range cases {
			for _, prepend := range []bool{true, false} {
				h, i := bytes.Clone(hba), bytes.Clone(ident)
				v := baseline
				appendLine := func(b []byte) []byte {
					if prepend {
						return append([]byte(extra), b...)
					}
					return append(b, extra...)
				}
				if kind == "hba" {
					h = appendLine(h)
					if prepend {
						v.HBA.Line += uint32(strings.Count(extra, "\n"))
					}
				} else {
					i = appendLine(i)
					if prepend {
						v.Ident.Line += uint32(strings.Count(extra, "\n"))
					}
				}
				// Pin the mutated bytes, so a digest mismatch cannot hide an
				// unsupported or shadowing grammar that the parser accepted.
				v.HBA.SHA256, v.Ident.SHA256 = sha256.Sum256(h), sha256.Sum256(i)
				if p.CheckAuthenticationSources(v, h, i) != installerbinding.ErrBinding {
					t.Fatalf("accepted %s syntax case %d prepend=%v", kind, n, prepend)
				}
			}
		}
	}
}

func TestAuthenticationCanonicalSelectedRecordsAndKeywordLiterals(t *testing.T) {
	for _, database := range []string{"aervium_lab", "all", "sameuser", "samerole", "samegroup", "replication"} {
		p, err := installerbinding.New(config(t, database), nil)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := p.Route()
		v, _ := sample()
		v.HBA.Record, v.Ident.Record, v.HBA.Line, v.Ident.Line = r.HBARule, r.IdentRule, 1, 1
		hba, ident := []byte(r.HBARule), []byte(r.IdentRule)
		v.HBA.SHA256, v.Ident.SHA256 = sha256.Sum256(hba), sha256.Sum256(ident)
		if p.CheckAuthenticationSources(v, hba, ident) != nil {
			t.Fatal("quoted keyword literal refused")
		}
		for _, altered := range []string{strings.TrimSuffix(r.HBARule, "\n"), " " + r.HBARule, strings.Replace(r.HBARule, " peer ", "\tpeer ", 1)} {
			v.HBA.SHA256 = sha256.Sum256([]byte(altered))
			if p.CheckAuthenticationSources(v, []byte(altered), ident) != installerbinding.ErrBinding {
				t.Fatal("noncanonical selected rule accepted")
			}
		}
	}
}

func TestAuthenticationSourceInclusiveBounds(t *testing.T) {
	p, baseline, _, _ := authenticationFixture(t)
	for _, hba := range []bool{true, false} {
		v := baseline
		rule := v.Ident.Record
		if hba {
			rule = v.HBA.Record
		}
		for _, b := range [][]byte{
			[]byte("#" + strings.Repeat("x", installerbinding.MaxAuthenticationBytes-len(rule)-2) + "\n" + rule),
			[]byte(strings.Repeat("\n", 4095) + rule),
		} {
			check := func(b []byte, selectedLine uint32) error {
				h, i := []byte(v.HBA.Record), []byte(v.Ident.Record)
				e := v
				e.HBA.Line, e.Ident.Line = 1, 1
				if hba {
					h, e.HBA.Line = b, selectedLine
				} else {
					i, e.Ident.Line = b, selectedLine
				}
				e.HBA.SHA256, e.Ident.SHA256 = sha256.Sum256(h), sha256.Sum256(i)
				return p.CheckAuthenticationSources(e, h, i)
			}
			line := uint32(bytes.Count(b, []byte{'\n'}))
			if check(b, line) != nil {
				t.Fatal("inclusive source bound refused")
			}
			if check(append([]byte{'\n'}, b...), line+1) != installerbinding.ErrBinding {
				t.Fatal("overflow source accepted")
			}
			if check(append(bytes.Clone(b), '\n'), line) != installerbinding.ErrBinding {
				t.Fatal("overflow after selected record accepted")
			}
			if check(b[:len(b)-1], line) != installerbinding.ErrBinding {
				t.Fatal("missing final LF accepted")
			}
			if check(nil, 1) != installerbinding.ErrBinding {
				t.Fatal("missing source accepted")
			}
		}
	}
}
