// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// Fake sessions inject one flag per column. A repeated table in the SQL
// would still return 17 flags while hiding state in the omitted table.
func TestInstallationEmptyQueryInventory(t *testing.T) {
	raw, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/schema-source-inventory-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Objects []struct{ Kind, Name string }
	}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		t.Fatal(err)
	}
	remaining := make(map[string]bool)
	for _, obj := range inventory.Objects {
		if obj.Kind == "table" && obj.Name != "aervium_manifest.installation" {
			remaining[obj.Name] = true
		}
	}
	sql, ok := strings.CutPrefix(qEmpty.sql, "SELECT ")
	terms := strings.Split(sql, ",")
	if !ok || len(terms) != len(remaining) || len(terms) != len(qEmpty.columns) {
		t.Fatal("empty-state query does not cover the application inventory")
	}
	for i, term := range terms {
		table, prefix := strings.CutPrefix(term, "EXISTS(SELECT 1 FROM ")
		table, suffix := strings.CutSuffix(table, ") AS "+qEmpty.columns[i].name)
		if !prefix || !suffix || !remaining[table] {
			t.Fatalf("unexpected or repeated application table at column %d", i+1)
		}
		delete(remaining, table)
	}
}

// All v1 values are one. A query selecting the same version twice under
// different aliases would pass a value-only check.
func TestInstallationManifestProjection(t *testing.T) {
	if len(qManifest.columns) != 16 || qManifest.columns[0].name != "singleton" || qManifest.columns[15].name != "source_inventory_sha256" {
		t.Fatal("unexpected installation descriptor")
	}
	var fields []string
	for _, col := range qManifest.columns[:15] {
		fields = append(fields, col.name+"::pg_catalog.int4 AS "+col.name)
	}
	fields = append(fields, "source_inventory_sha256")
	if qManifest.sql != "SELECT "+strings.Join(fields, ",")+" FROM aervium_manifest.installation LIMIT 2" {
		t.Fatal("installation query must read each declared field under its own name")
	}
}

// A successful inspection cannot authorize a later transaction. Every stage
// must read its own installation record before use, even with valid account,
// registration and key observations in the fake session.
func TestInstallationRefusalBeforeProvision(t *testing.T) {
	for _, stage := range []string{"inspect", "register", "begin", "advance", "reserve"} {
		for _, fault := range []string{"missing", "duplicate", "version", "digest", "null", "short"} {
			t.Run(stage+"/"+fault, func(t *testing.T) {
				c, f, _ := freshFixture(t)
				row := f.rows[qManifest.sql][0]
				switch fault {
				case "missing":
					f.rows[qManifest.sql] = nil
				case "duplicate":
					f.rows[qManifest.sql] = [][][]byte{row, row}
				case "version":
					row[4] = []byte("2")
				case "digest":
					row[15][2] ^= 1
				case "null":
					row[1] = nil
				case "short":
					f.rows[qManifest.sql][0] = row[:15]
				}
				var out Outcome
				var err error
				switch stage {
				case "inspect":
					out, err = c.InspectFresh()
				case "register":
					out, err = c.RegisterFresh(f.key, f.at)
				case "begin":
					out, err = c.BeginFresh(f.key)
				case "advance":
					var at UTC
					at, out, err = c.AdvanceTime(f.at)
					if at != (UTC{}) {
						t.Fatal("incompatible installation returned a watermark")
					}
				case "reserve":
					var ordinal uint32
					ordinal, out, err = c.ReserveAttempt(f.key.ID)
					if ordinal != 0 {
						t.Fatal("incompatible installation returned an attempt")
					}
				}
				if err != ErrRejected || out.Commit != RolledBack || f.state != 'I' || c.fresh != nil {
					t.Fatal("incompatible installation did not roll back cleanly")
				}
				// Ignore timeout values, which depend on the remaining deadline.
				var got []string
				for _, sql := range f.calls {
					if !strings.HasPrefix(sql, "SET LOCAL statement_timeout = ") && !strings.HasPrefix(sql, "SET LOCAL lock_timeout = ") {
						got = append(got, sql)
					}
				}
				want := []string{qSession.sql, beginSQL}
				if stage == "begin" {
					want = append(want, qAnchor.sql)
				}
				want = append(want, qManifest.sql, "ROLLBACK")
				if !slices.Equal(got, want) {
					t.Fatal("expected installation check before use and immediate rollback")
				}
			})
		}
	}
}
