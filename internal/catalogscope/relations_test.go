// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	"strings"
	"testing"
	"time"
)

type relationFakeSession struct {
	rows     [2]*fakeRows
	contexts []context.Context
	queries  int
	closes   int
	queryErr error
	hook     func(int)
}

func (s *relationFakeSession) Query(ctx context.Context, sql string) (Rows, error) {
	i := s.queries
	if i > 1 || i == 0 && sql != relationMetadataSQL || i == 1 && (sql != relationColumnsSQL || s.rows[0].closes != 1) {
		return nil, errScopePrivate
	}
	s.queries++
	s.contexts = append(s.contexts, ctx)
	if s.hook != nil {
		s.hook(i)
	}
	return s.rows[i], s.queryErr
}
func (s *relationFakeSession) Close() error { s.closes++; return nil }

func relationFixture() *relationFakeSession {
	s := &relationFakeSession{rows: [2]*fakeRows{
		{names: strings.Fields("schema name owner kind persistence access_method column_count check_count has_index has_rules has_triggers has_subclass row_security force_row_security is_shared is_partition replica_identity no_typed_table no_rewrite no_partition_bound no_options default_tablespace acl_default acl_empty row_type_linked array_type_linked toast_present toast_linked")},
		{names: strings.Fields("schema relation ordinal name type_schema type type_modifier dimensions not_null dropped is_local inheritance_count has_default has_missing no_missing_payload no_identity no_generated storage default_compression no_options no_fdw_options collation_absent collation_schema collation acl_default acl_empty")},
	}}
	counts := map[string]int64{}
	names := map[string]string{}
	order := []string{}
	for _, line := range strings.Split(strings.TrimSpace(relationColumnOracle), "\n") {
		p := strings.Fields(line)
		schema, table, column, typ := p[0], p[1], p[2], p[3]
		if counts[table] == 0 {
			order = append(order, table)
			names[table] = schema
		}
		counts[table]++
		pgType := typ
		switch typ {
		case "smallint":
			pgType = "int2"
		case "integer":
			pgType = "int4"
		case "bigint":
			pgType = "int8"
		case "boolean":
			pgType = "bool"
		}
		storage := "p"
		if typ == "bytea" || typ == "text" {
			storage = "x"
		}
		var coSchema, co any
		if p[5] != "none" {
			coSchema, co = "pg_catalog", p[5]
		}
		s.rows[1].data = append(s.rows[1].data, []any{schema, table, counts[table], column, "pg_catalog", pgType, int64(-1), int64(0), p[4] == "notnull", false, true, int64(0), false, false, true, true, true, storage, true, true, true, p[5] == "none", coSchema, co, true, nil})
	}
	for _, table := range order {
		s.rows[0].data = append(s.rows[0].data, []any{names[table], table, "aervium_storage_owner", "r", "p", "heap", counts[table], int64(1), true, false, false, false, false, false, false, false, "d", true, true, true, true, true, false, false, true, true, false, nil})
	}
	return s
}

func relationCollect(t *testing.T, s *relationFakeSession) []map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, e := collectRelationRecords(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	if len(r) != 18 || s.queries != 2 || s.closes != 0 || s.rows[0].closes != 1 || s.rows[1].closes != 1 {
		t.Fatal("incomplete result or wrong outer cleanup owner")
	}
	return r
}

func TestRelationPureFullOrderedSourceColumns(t *testing.T) {
	s := relationFixture()
	if len(s.rows[1].data) != 156 {
		t.Fatal("literal source column oracle count")
	}
	for lo, hi := 0, len(s.rows[1].data)-1; lo < hi; lo, hi = lo+1, hi-1 {
		s.rows[1].data[lo], s.rows[1].data[hi] = s.rows[1].data[hi], s.rows[1].data[lo]
	}
	r := relationCollect(t, s)
	count := 0
	shaNames := 0
	for i, record := range r {
		if !relationRecordValid(record) || i > 0 && r[i-1]["name"].(string) >= record["name"].(string) {
			t.Fatal("noncanonical relation set")
		}
		cols := record["columns"].([]any)
		count += len(cols)
		for j, v := range cols {
			column := v.(map[string]any)
			if column["ordinal"] != int64(j)+1 {
				t.Fatal("column order changed")
			}
			if strings.HasSuffix(column["name"].(string), "sha256") {
				shaNames++
			}
		}
	}
	if count != 156 || shaNames != 2 {
		t.Fatal("digit-bearing source column silently missing")
	}
	if s.contexts[0] != s.contexts[1] {
		t.Fatal("helper renewed original context")
	}
}

func TestRelationPureMetadataRefusals(t *testing.T) {
	for field, bad := range map[string]any{"schema": "public", "owner": nil, "kind": "v", "persistence": "u", "access_method": nil, "column_count": int64(4), "check_count": int64(-1), "has_index": false, "has_rules": true, "has_subclass": true, "row_security": true, "force_row_security": true, "is_shared": true, "is_partition": true, "replica_identity": "f", "no_typed_table": false, "no_rewrite": false, "no_partition_bound": false, "no_options": false, "default_tablespace": false, "row_type_linked": nil, "array_type_linked": false, "toast_present": true, "toast_linked": true} {
		t.Run(field, func(t *testing.T) {
			s := relationFixture()
			for i, n := range s.rows[0].names {
				if n == field {
					s.rows[0].data[0][i] = bad
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if r, e := collectRelationRecords(ctx, s); e == nil || r != nil {
				t.Fatal("bad metadata accepted")
			}
		})
	}
	// Native TOAST presence/check counts are captured, not invented from source.
	s := relationFixture()
	s.rows[0].data[0][7] = int64(12)
	s.rows[0].data[0][26] = true
	s.rows[0].data[0][27] = true
	if relationCollect(t, s)[0] == nil {
		t.Fatal("captured native metadata absent")
	}
}

func TestRelationPureAttributeRefusals(t *testing.T) {
	for field, bad := range map[string]any{"schema": "public", "relation": "other", "ordinal": int64(2), "name": "other", "type_schema": nil, "type": "text", "type_modifier": int64(4), "dimensions": int64(1), "not_null": false, "dropped": true, "is_local": false, "inheritance_count": int64(1), "has_default": true, "has_missing": true, "no_missing_payload": false, "no_identity": false, "no_generated": false, "storage": "x", "default_compression": false, "no_options": false, "no_fdw_options": false, "collation_absent": false, "collation_schema": "pg_catalog", "collation": "C", "acl_default": false} {
		t.Run(field, func(t *testing.T) {
			s := relationFixture()
			for i, n := range s.rows[1].names {
				if n == field {
					s.rows[1].data[0][i] = bad
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if r, e := collectRelationRecords(ctx, s); e == nil || r != nil {
				t.Fatal("bad attribute accepted")
			}
		})
	}
	// description uses the implicit default; immutable textual IDs use C.
	for _, target := range []string{"description", "public_id"} {
		s := relationFixture()
		for _, row := range s.rows[1].data {
			if row[1] == "live_principal" && row[3] == target {
				row[23] = "other"
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if r, e := collectRelationRecords(ctx, s); e == nil || r != nil {
			t.Fatal("collation substitution accepted")
		}
		cancel()
	}
}

func TestRelationPureMissingDuplicateAndOverflow(t *testing.T) {
	for index := range 2 {
		for _, mode := range []string{"missing", "duplicate", "overflow"} {
			t.Run(string(rune('0'+index))+mode, func(t *testing.T) {
				s := relationFixture()
				rows := s.rows[index]
				switch mode {
				case "missing":
					rows.data = rows.data[1:]
				case "duplicate":
					rows.data[0] = rows.data[1]
				case "overflow":
					rows.data = append(rows.data, rows.data[0])
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if r, e := collectRelationRecords(ctx, s); e == nil || r != nil {
					t.Fatal("incomplete/mutated relation accepted")
				}
				if mode == "overflow" && rows.scans != len(rows.data)-1 {
					t.Fatal("overflow row scanned")
				}
				if s.closes != 0 {
					t.Fatal("helper closed outer session")
				}
			})
		}
	}
}

func TestRelationPureOriginalCleanupAndCancellation(t *testing.T) {
	for _, phase := range []string{"query", "row-close", "cleanup", "expired", "cancel"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			s := relationFixture()
			switch phase {
			case "query":
				s.queryErr = errScopePrivate
			case "row-close":
				s.rows[0].afterCloseErr = errScopePrivate
			case "cleanup":
				s.rows[0].closeErr = errScopePrivate
			case "expired":
				cancel()
			case "cancel":
				s.hook = func(i int) {
					if i == 1 {
						cancel()
					}
				}
			}
			r, e := collectRelationRecords(ctx, s)
			if e == nil || r != nil || strings.Contains(e.Error(), errScopePrivate.Error()) || s.closes != 0 {
				t.Fatal("cleanup/cancellation failed")
			}
			if phase == "cleanup" && e != ErrCleanup {
				t.Fatal("lost unknown cleanup")
			}
			if phase == "expired" && s.queries != 0 {
				t.Fatal("expired attempt queried")
			}
			if phase != "expired" && s.rows[0].closes != 1 {
				t.Fatal("returned result not closed")
			}
		})
	}
}

func TestRelationPureRecordValidatorAndFixedSQL(t *testing.T) {
	r := relationCollect(t, relationFixture())[0]
	r["unknown"] = true
	if relationRecordValid(r) {
		t.Fatal("unknown metadata accepted")
	}
	delete(r, "unknown")
	columns := r["columns"].([]any)
	columns[0].(map[string]any)["unknown"] = true
	if relationRecordValid(r) {
		t.Fatal("unknown column field accepted")
	}
	if !strings.Contains(relationMetadataSQL, "LIMIT 19;") || !strings.Contains(relationColumnsSQL, "LIMIT 157;") || strings.Contains(relationColumnsSQL, "NOT a.attisdropped") || strings.Contains(relationColumnsSQL, "a.attisdropped = false") {
		t.Fatal("source slot cap/drop profile changed")
	}
	if !strings.Contains(relationColumnsSQL, "(a.attmissingval IS NULL)") || strings.Contains(relationColumnsSQL, "a.attmissingval::") {
		t.Fatal("missing payload read")
	}
	if !strings.Contains(relationMetadataSQL, "rt.typrelid = c.oid") || !strings.Contains(relationMetadataSQL, "at.typelem = rt.oid") {
		t.Fatal("reciprocal row/array linkage omitted")
	}
}

func TestRelationPureBooleanColumnFromFullSource(t *testing.T) {
	s := relationFixture()
	if len(s.rows[1].data) != 156 {
		t.Fatal("full source ordinary column count")
	}
	records := relationCollect(t, s)
	for _, r := range records {
		if r["name"] == "trust_binding" {
			for _, value := range r["columns"].([]any) {
				c := value.(map[string]any)
				if c["name"] == "is_root" {
					if c["type"] != "bool" || c["ordinal"] != int64(9) || c["not_null"] != true || c["storage"] != "p" {
						t.Fatal("boolean binding")
					}
					return
				}
			}
		}
	}
	t.Fatal("source boolean column omitted")
}

func TestRelationPureNamespaceLiteralIsSingleIdentifier(t *testing.T) {
	for _, sql := range []string{relationMetadataSQL, s06} {
		if strings.Contains(sql, "'pg_catalog.pg_toast'::pg_catalog.regnamespace") || !strings.Contains(sql, "'pg_toast'::pg_catalog.regnamespace") {
			t.Fatal("regnamespace input must have one name, not schema qualification")
		}
	}
}
