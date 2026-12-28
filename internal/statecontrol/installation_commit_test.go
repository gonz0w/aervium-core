// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"slices"
	"strings"
	"testing"
)

// The fake session supplies readback values independently of the fixed
// INSERT. Verify the actual statement against the reader's column order.
func TestSchemaInstallPureManifestWrite(t *testing.T) {
	x, f, _ := schemaPure(t)
	defer schemaPureRelease(x)
	if _, err := x.Prepare(); err != nil {
		t.Fatal(err)
	}
	row := f.rows[qManifest.sql][0]
	if len(row) != 16 || len(qManifest.columns) != len(row) {
		t.Fatal("unexpected manifest width")
	}
	var fields, values []string
	for i, col := range qManifest.columns {
		fields = append(fields, col.name)
		values = append(values, string(row[i]))
	}
	values[15] = "decode('" + strings.TrimPrefix(values[15], `\x`) + "', 'hex')"
	const prefix = "INSERT INTO aervium_manifest.installation "
	want := prefix + "(" + strings.Join(fields, ", ") + ") VALUES (" + strings.Join(values, ", ") + ");"
	found := false
	for _, sql := range f.calls {
		if strings.HasPrefix(sql, prefix) {
			if found || sql != want {
				t.Fatal("repeated or incompatible manifest insert")
			}
			found = true
		}
		if sql == qManifest.sql && !found {
			t.Fatal("manifest read before insert")
		}
	}
	if !found || !slices.Contains(f.calls, qManifest.sql) {
		t.Fatal("missing manifest insert or readback")
	}
	if _, err := x.Abort(); err != nil {
		t.Fatal(err)
	}
}

// Inject drift only after a successful prepare, while the original
// transaction is held. Commit must independently establish both predicates.
func TestSchemaInstallPureCommitRechecksInstallation(t *testing.T) {
	check := func(t *testing.T, query querySpec, mutate func([][][]byte) [][][]byte) {
		t.Helper()
		x, f, _ := schemaPure(t)
		defer schemaPureRelease(x)
		if out, err := x.Prepare(); err != nil || out.Commit != NoCommitAttempt || f.state != 'T' {
			t.Fatal("initial installation did not prepare")
		}
		f.calls = nil
		f.rows[query.sql] = mutate(f.rows[query.sql])
		out, err := x.Commit()
		if err != ErrRejected || out.Commit != RolledBack || f.state != 'I' || slices.Contains(f.calls, "COMMIT") {
			t.Fatal("drift reached commit or escaped rollback")
		}
		manifest := slices.Index(f.calls, qManifest.sql)
		empty := slices.Index(f.calls, qEmpty.sql)
		if manifest < 0 || (query.sql == qManifest.sql && empty >= 0) || (query.sql == qEmpty.sql && empty <= manifest) {
			t.Fatal("missing or out-of-order final check")
		}
		n := len(f.calls)
		if f.calls[n-1] != "ROLLBACK" || slices.Index(f.calls, "ROLLBACK") != n-1 {
			t.Fatal("expected one final rollback")
		}
		if _, err := x.Commit(); err == nil || len(f.calls) != n {
			t.Fatal("rejected installation retried")
		}
	}
	for name, q := range map[string]querySpec{"manifest": qManifest, "empty": qEmpty} {
		t.Run(name+"-missing", func(t *testing.T) {
			check(t, q, func(_ [][][]byte) [][][]byte { return nil })
		})
		t.Run(name+"-duplicate", func(t *testing.T) {
			check(t, q, func(rows [][][]byte) [][][]byte { return append(rows, rows[0]) })
		})
		for i, col := range q.columns {
			t.Run(col.name, func(t *testing.T) {
				check(t, q, func(rows [][][]byte) [][][]byte {
					switch {
					case q.sql == qEmpty.sql:
						rows[0][i] = []byte("t")
					case col.name == "source_inventory_sha256":
						rows[0][i][2] ^= 1
					default:
						rows[0][i] = []byte("2")
					}
					return rows
				})
			})
		}
	}
}
