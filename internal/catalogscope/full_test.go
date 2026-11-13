// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// A complete invented PUBLIC metadata stream, not a server transcript, native
// expected profile, role/password receipt or permission to activate anything.
type fullSourceSession struct {
	rows          []*fakeRows
	calls, closes int
	installed     bool
	contexts      []context.Context
	hook          func(int)
	closeErr      error
}

func fullSourceFixture(installed bool) *fullSourceSession {
	p := projectionFixture()
	s := &fullSourceSession{installed: installed}
	s.rows = append(s.rows, p.scope.rows[:]...)
	s.rows = append(s.rows, p.functions.rows[:]...)
	s.rows = append(s.rows, p.relations.rows[:]...)
	q := fullQuerySpecs(installed)[12:15]
	roles := &fakeRows{names: q[0].columns}
	for _, n := range fullRoleNames {
		roles.data = append(roles.data, []any{n, false, false, false, false, n == "aervium_runtime" || n == "aervium_migrator", false, false, int64(-1), true, true})
	}
	s.rows = append(s.rows, roles, &fakeRows{names: q[1].columns}, &fakeRows{names: q[2].columns})
	// The old selected fixture deliberately captured illustrative native fields.
	// A complete invented stream must reconcile those with the other families.
	metadata := privilegePureFixture()
	structureMetadata := structureFixture()
	acls := map[string]map[string]any{}
	for _, r := range metadata["acl_objects"] {
		acls[privilegeObjectFrom(r)] = r
	}
	for _, row := range p.relations.rows[0].data {
		n := row[1].(string)
		qualified := tables[n] + "." + n
		count := int64(0)
		hasTrigger := false
		for _, r := range structureMetadata["constraints"] {
			if text(r["relation"], qualified) && text(r["kind"], "c") {
				count++
			}
		}
		for _, r := range structureMetadata["triggers"] {
			hasTrigger = hasTrigger || text(r["relation"], qualified)
		}
		for i, key := range relationMetadataColumns {
			switch key {
			case "check_count":
				row[i] = count
			case "has_triggers":
				row[i] = hasTrigger
			case "acl_default", "acl_empty":
				row[i] = acls[privilegeObjectKey("table", tables[n], n, "")][key]
			}
		}
	}
	for _, row := range p.relations.rows[1].data {
		schema, n, col := row[0].(string), row[1].(string), row[3].(string)
		for i, key := range relationAttributeColumns {
			if key == "acl_default" || key == "acl_empty" {
				row[i] = acls[privilegeObjectKey("column", schema, n, col)][key]
			}
		}
	}
	structure := structureSessionFixture()
	s.rows = append(s.rows, structure.rows...)
	privilege := privilegePureRows()
	s.rows = append(s.rows, privilege.rows...)
	return s
}
func (s *fullSourceSession) Query(ctx context.Context, sql string) (Rows, error) {
	q, ok := FullQuerySpec(s.calls, s.installed)
	if !ok || q.SQL != sql || s.closes != 0 || s.calls >= len(s.rows) || (s.calls > 0 && s.rows[s.calls-1].closes != 1) {
		return nil, errScopePrivate
	}
	i := s.calls
	s.calls++
	s.contexts = append(s.contexts, ctx)
	if s.hook != nil {
		s.hook(i)
	}
	return s.rows[i], nil
}
func (s *fullSourceSession) Close() error { s.closes++; return s.closeErr }

func TestFullPureSourceQueriesAndLosslessScalars(t *testing.T) {
	// R01 legacy retains int4; the distinct full statement must project bigint
	// to agree with the strict wire OID20 before any actual driver decoding.
	if !strings.Contains(fullRolesSQL, "r.rolconnlimit::bigint AS connection_limit") {
		t.Fatal("full role wire integer cast")
	}
	s := fullSourceFixture(false)
	if len(s.rows) != 36 {
		t.Fatal("source query sequence")
	}
	for i, r := range s.rows {
		q, ok := FullQuerySpec(i, false)
		if !ok || q.MaxRows < 1 || len(q.Columns) != len(r.names) {
			t.Fatalf("query shape %d", i)
		}
		for j, c := range q.Columns {
			if c.Name != r.names[j] {
				t.Fatalf("column %d/%d", i, j)
			}
		}
		for _, row := range r.data {
			for j, v := range row {
				if v == nil {
					continue
				}
				c := q.Columns[j]
				switch value := v.(type) {
				case string:
					if c.OID != 25 || len(value) > c.MaxBytes {
						t.Fatalf("text wire %d/%s", i, c.Name)
					}
				case bool:
					if c.OID != 16 {
						t.Fatalf("bool wire %d/%s", i, c.Name)
					}
				case int64:
					if c.OID != 20 {
						t.Fatalf("integer wire %d/%s", i, c.Name)
					}
				default:
					t.Fatalf("non-scalar %d/%s %T", i, c.Name, v)
				}
			}
		}
		found, ok := SpecForStatement(q.SQL)
		if !ok || found.SQL != q.SQL {
			t.Fatal("compiled statement missing")
		}
		want := q.Columns[0]
		found.Columns[0] = ColumnSpec{Name: "foreign", MaxBytes: 1 << 30}
		lookup, _ := SpecForStatement(q.SQL)
		if lookup.Columns[0] != want {
			t.Fatal("mutable statement whitelist")
		}
		q.Columns[0].Name = "changed"
		again, _ := FullQuerySpec(i, false)
		if again.Columns[0].Name == "changed" {
			t.Fatal("mutable whitelist")
		}
	}
	for _, i := range []int{-1, 36, 1 << 30} {
		if _, ok := FullQuerySpec(i, true); ok {
			t.Fatal("unrecognized query")
		}
	}
	if _, ok := SpecForStatement("SELECT 1;"); ok {
		t.Fatal("arbitrary SQL")
	}
	q, _ := FullQuerySpec(0, true)
	if q.SQL == s00 || q.SQL != installedContextSQL {
		t.Fatal("fixture target admitted as installed target")
	}
	want := q.Columns[0]
	q.Columns[0] = ColumnSpec{Name: "foreign", MaxBytes: 1 << 30}
	installed, ok := FullQuerySpec(0, true)
	fixture, fixtureOK := FullQuerySpec(0, false)
	if !ok || !fixtureOK || installed.Columns[0] != want || fixture.Columns[0] != want || installed.SQL != installedContextSQL || fixture.SQL != s00 {
		t.Fatal("installed/fixture source table alias")
	}
}

func TestFullPureCompleteCollectionAndBothInputValidation(t *testing.T) {
	s := fullSourceFixture(false)
	r, e := CollectFull(context.Background(), "aervium_runtime", s)
	if e != nil || s.calls != 36 || s.closes != 1 {
		t.Fatal("complete source pipeline", e, s.calls, s.closes)
	}
	for _, ctx := range s.contexts {
		if ctx != s.contexts[0] {
			t.Fatal("context renewal")
		}
	}
	if ValidateFull(r.Bytes) != nil || CompareFull(r.Bytes, r.Bytes) != nil {
		t.Fatal("complete semantics rejected")
	}
	var value any
	d := json.NewDecoder(bytes.NewReader(r.Bytes))
	d.UseNumber()
	if d.Decode(&value) != nil {
		t.Fatal("decode")
	}
	if !bytes.Equal(projectionEncodeTest(t, value), r.Bytes) {
		t.Fatal("independent encoder")
	}
	obj := value.(map[string]any)
	families := obj["families"].(map[string]any)
	if len(families) != 10 {
		t.Fatal("missing family")
	}
	for _, mutate := range []func(map[string]any){
		func(m map[string]any) { m["extra"] = true },
		func(m map[string]any) { delete(m["families"].(map[string]any), "columns") },
		func(m map[string]any) {
			m["families"].(map[string]any)["columns"].([]any)[0].(map[string]any)["ordinal"] = json.Number("2")
		},
		func(m map[string]any) {
			m["families"].(map[string]any)["roles_membership"].(map[string]any)["memberships"] = []any{true}
		},
		func(m map[string]any) {
			m["families"].(map[string]any)["acl_defaults_effective_rights"].(map[string]any)["column_rights"].([]any)[0].(map[string]any)["grantable"] = true
		},
	} {
		var m map[string]any
		decoder := json.NewDecoder(bytes.NewReader(r.Bytes))
		decoder.UseNumber()
		if decoder.Decode(&m) != nil {
			t.Fatal("decode")
		}
		mutate(m)
		bad := projectionEncodeTest(t, m)
		if CompareFull(bad, bad) == nil || CompareFull(r.Bytes, bad) == nil || CompareFull(bad, r.Bytes) == nil {
			t.Fatal("invalid matching artifact accepted")
		}
	}
}

func TestFullPureEveryBoundaryCleanupAndBorrowedInstalledSession(t *testing.T) {
	for i := 0; i < 36; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s := fullSourceFixture(false)
		s.hook = func(at int) {
			if at == i {
				cancel()
			}
		}
		r, e := CollectFull(ctx, "aervium_runtime", s)
		cancel()
		if e == nil || len(r.Bytes) != 0 || s.calls != i+1 || s.closes != 1 {
			t.Fatalf("boundary%d", i)
		}
	}
	s := fullSourceFixture(false)
	s.closeErr = errScopePrivate
	r, e := CollectFull(context.Background(), "aervium_runtime", s)
	if e != ErrCleanup || len(r.Bytes) != 0 || s.closes != 1 {
		t.Fatal("uncertain original cleanup")
	}
	s = fullSourceFixture(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, e = ObserveInstalled(ctx, "aervium_runtime", s)
	if e != nil || s.calls != 36 || s.closes != 0 || len(r.Bytes) == 0 {
		t.Fatal("borrowed original owner released", e)
	}
	for _, observed := range s.contexts {
		if observed != ctx {
			t.Fatal("installed context changed")
		}
	}
}

// Export only on an explicit source-test request. The optional file contains
// invented PUBLIC scalar rows and canonical metadata for intercepted C13 tests.
// It is never read by production and is conspicuously not a native expectation.
func TestFullPureExportPublicFixture(t *testing.T) {
	if os.Getenv("AERVIUM_PUBLIC_SOURCE_FIXTURE") != "1" {
		t.Skip("explicit public source fixture export only")
	}
	s := fullSourceFixture(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, e := ObserveInstalled(ctx, "aervium_runtime", s)
	if e != nil {
		t.Fatal(e)
	}
	rows := []any{}
	for _, r := range s.rows {
		rows = append(rows, r.data)
	}
	var encoded bytes.Buffer
	writer := json.NewEncoder(&encoded)
	writer.SetEscapeHTML(false)
	writer.SetIndent("", "  ")
	if writer.Encode(map[string]any{"notice": "INVENTED PUBLIC SOURCE METADATA; NOT A NATIVE PROFILE OR AUTHORITY", "descriptor": json.RawMessage(r.Bytes), "rows": rows}) != nil {
		t.Fatal("public fixture encoding")
	}
	if os.WriteFile("../../.tools/catalog-invented-public-fixture.json", encoded.Bytes(), 0600) != nil {
		t.Fatal("public fixture export")
	}

}
