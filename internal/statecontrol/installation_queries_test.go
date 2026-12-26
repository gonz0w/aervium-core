// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"encoding/json"
	"os"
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
