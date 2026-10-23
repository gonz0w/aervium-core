// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	"encoding/hex"
	"fmt"
	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"sort"
	"strings"
	"testing"
	"time"
)

// These are invented public metadata, NOT a native baseline or a DB transcript.
// Names/deparse choices illustrate collection; they grant no runtime permission.
func structureFixture() map[string][]map[string]any {
	out := map[string][]map[string]any{"constraints": {}, "indexes": {}, "generated": {}, "triggers": {}, "dependencies": {}, "denials": {{"forbidden_structure": false}}}
	counter := 0
	add := func(table, kind string, columns []string, ref string, foreign []string) {
		counter++
		relation := tables[table] + "." + table
		name := fmt.Sprintf("synthetic_%d", counter)
		r := map[string]any{"relation": relation, "name": name, "kind": kind, "deferrable": false, "deferred": false, "enforced": true, "validated": true, "is_local": true, "inheritance_count": int64(0), "no_inherit": false, "period": false, "no_domain": true, "no_parent": true, "no_exclusion": true, "no_delete_set": true, "backing_index": nil, "referenced_relation": nil, "update_action": " ", "delete_action": " ", "match": " ", "key_count": int64(len(columns)), "keys_well_formed": true, "foreign_arrays_valid": true, "definition_hex": nil, "expression_absent": true, "namespace_linked": true, "keys": []any{}}
		if kind == "c" {
			r["expression_absent"] = false
			r["definition_hex"] = hex.EncodeToString([]byte("CHECK ((synthetic IS NOT NULL))"))
		}
		if kind == "f" {
			r["referenced_relation"] = ref
			r["update_action"] = "a"
			r["delete_action"] = "a"
			r["match"] = "s"
		}
		keys := []any{}
		for i, col := range columns {
			k := map[string]any{}
			for _, n := range structureColumns[1] {
				k[n] = nil
			}
			typ := structureColumnType(table, col)
			k["relation"] = relation
			k["name"] = name
			k["ordinal"] = int64(i + 1)
			k["column_name"] = col
			k["type_schema"] = "pg_catalog"
			k["type"] = typ
			if kind == "f" {
				ft := structureColumnType(structureTable(ref), foreign[i])
				k["referenced_column"] = foreign[i]
				k["referenced_type_schema"] = "pg_catalog"
				k["referenced_type"] = ft
				for _, p := range []string{"pf", "pp", "ff"} {
					left, right := ft, typ
					if p == "pp" {
						right = ft
					}
					if p == "ff" {
						left = typ
					}
					k[p+"_schema"] = "pg_catalog"
					k[p+"_name"] = "="
					k[p+"_left_schema"] = "pg_catalog"
					k[p+"_right_schema"] = "pg_catalog"
					k[p+"_left"] = left
					k[p+"_right"] = right
				}
			}
			keys = append(keys, k)
		}
		r["keys"] = keys
		out["constraints"] = append(out["constraints"], r)
		if kind == "p" || kind == "u" {
			ix := structureFixtureIndex(tables[table]+"."+name, relation, columns, kind == "p", true, true)
			r["backing_index"] = ix["name"]
			out["indexes"] = append(out["indexes"], ix)
		}
	}
	tableNames := make([]string, 0, len(tables))
	for n := range tables {
		tableNames = append(tableNames, n)
	}
	sort.Strings(tableNames)
	for _, table := range tableNames {
		for _, c := range relationExpectedColumns(table) {
			if c.notNull {
				add(table, "n", []string{c.name}, "", nil)
			}
		}
		for i := 0; i < structureExpectedChecks[table]; i++ {
			add(table, "c", []string{relationExpectedColumns(table)[0].name}, "", nil)
		}
		for _, e := range structureExpectedKeys[table] {
			var foreign []string
			if e.foreign != "" {
				foreign = strings.Split(e.foreign, ",")
			}
			add(table, e.kind, strings.Split(e.columns, ","), e.referenced, foreign)
		}
		r := map[string]any{}
		for _, n := range structureColumns[4] {
			r[n] = nil
		}
		r["parent"] = tables[table] + "." + table
		r["present"] = false
		r["acl_default"] = true
		r["columns"] = []any{}
		out["generated"] = append(out["generated"], r)
	}
	for _, r := range out["constraints"] {
		if !text(r["kind"], "f") {
			continue
		}
		_, fk := structureKeyColumns(r)
		for _, ix := range out["indexes"] {
			if text(ix["relation"], stringCell(r, "referenced_relation")) && structureIndexColumns(ix) == fk {
				r["backing_index"] = ix["name"]
				break
			}
		}
		for fn, bits := range map[string]int64{"RI_FKey_check_ins": 5, "RI_FKey_check_upd": 17, "RI_FKey_noaction_del": 9, "RI_FKey_noaction_upd": 17} {
			own, ref := r["relation"], r["referenced_relation"]
			if strings.HasPrefix(fn, "RI_FKey_noaction_") {
				own, ref = ref, own
			}
			tr := map[string]any{"relation": own, "referenced_relation": ref, "constraint": structureKey("constraints", r), "function_schema": "pg_catalog", "function": fn, "function_signature": true, "bits": bits, "enabled": "O", "internal": true, "deferrable": false, "deferred": false, "no_parent": true, "no_args": true, "no_columns": true, "no_when": true, "no_transition": true, "backing_index": r["backing_index"]}
			out["triggers"] = append(out["triggers"], tr)
			symbol := stringCell(tr, "constraint") + "/" + stringCell(tr, "relation") + "/" + fmt.Sprint(bits) + "/pg_catalog." + fn + "()"
			out["dependencies"] = append(out["dependencies"], structureFixtureDependency("trigger", symbol, "constraint", stringCell(tr, "constraint"), "i"))
		}
	}
	out["indexes"] = append(out["indexes"], structureFixtureIndex("aervium_identity.live_principal_name", "aervium_identity.live_principal", []string{"environment_id", "account_id", "kind", "@"}, false, false, true), structureFixtureIndex("aervium_identity.live_session_slot", "aervium_identity.live_credential", []string{"environment_id", "account_id", "live_slot"}, false, true, false))
	for table, ns := range tables {
		key := ns + "." + table
		out["dependencies"] = append(out["dependencies"], structureFixtureDependency("type", "row:"+key, "relation", key, "i"), structureFixtureDependency("type", "array:"+key, "type", "row:"+key, "i"))
	}
	for _, r := range out["constraints"] {
		if text(r["kind"], "p") || text(r["kind"], "u") {
			out["dependencies"] = append(out["dependencies"], structureFixtureDependency("index", stringCell(r, "backing_index"), "constraint", structureKey("constraints", r), "i"))
		}
	}
	return out
}
func structureFixtureIndex(name, relation string, columns []string, primary, exprAbsent, predAbsent bool) map[string]any {
	generated := strings.HasPrefix(relation, "toast:")
	schema := tables[structureTable(relation)]
	if generated {
		schema = "pg_toast"
	}
	r := map[string]any{"name": name, "relation": relation, "generated": generated, "schema": schema, "owner": "aervium_storage_owner", "kind": "i", "persistence": "p", "access_method": "btree", "attribute_count": int64(len(columns)), "key_count": int64(len(columns)), "unique": true, "nulls_not_distinct": false, "primary": primary, "exclusion": false, "immediate": true, "clustered": false, "valid": true, "check_xmin": false, "ready": true, "live": true, "replica_identity": false, "no_options": true, "default_tablespace": true, "arrays_valid": true, "attribute_catalog_valid": true, "expressions_hex": nil, "predicate_hex": nil, "expressions_absent": exprAbsent, "predicate_absent": predAbsent, "acl_default": true, "acl_empty": nil, "keys": []any{}}
	if !exprAbsent {
		r["expressions_hex"] = hex.EncodeToString([]byte("lower(name)"))
	}
	if !predAbsent {
		r["predicate_hex"] = hex.EncodeToString([]byte("(kind = 4)"))
	}
	keys := []any{}
	for i, c := range columns {
		typ := structureColumnType(structureTable(relation), c)
		if c == "@" {
			typ = "text"
		}
		if generated {
			typ = []string{"oid", "int4"}[i]
		}
		ops := typ + "_ops"
		fam := ops
		if strings.HasPrefix(typ, "int") {
			fam = "integer_ops"
		}
		var col, cs, cn any = c, nil, nil
		expression := c == "@"
		if expression {
			col = nil
		}
		if typ == "text" {
			cs, cn = "pg_catalog", "C"
		}
		keys = append(keys, map[string]any{"name": name, "ordinal": int64(i + 1), "column_name": col, "expression": expression, "type_schema": "pg_catalog", "type": typ, "opclass_schema": "pg_catalog", "opclass": ops, "opfamily_schema": "pg_catalog", "opfamily": fam, "input_type_schema": "pg_catalog", "input_type": typ, "opclass_method": "btree", "opfamily_method": "btree", "opclass_default": true, "key_type_absent": true, "key_type_schema": nil, "key_type": nil, "collation_absent": typ != "text", "collation_schema": cs, "collation": cn, "options": int64(0), "descending": false, "nulls_first": false, "attribute_name": c, "storage": "p", "attribute_plain": true, "layout_matches_type": true})
	}
	for _, v := range keys {
		k := v.(map[string]any)
		if text(k["type"], "bytea") || text(k["type"], "text") {
			k["storage"] = "x"
		}
		if flag(k["expression"], true) {
			k["attribute_name"] = "lower"
		}
	}
	r["keys"] = keys
	return r
}
func structureFixtureDependency(kind, key, refKind, refKey, dependency string) map[string]any {
	return map[string]any{"kind": kind, "object": key, "column_name": nil, "column_resolved": true, "referenced_kind": refKind, "referenced_object": refKey, "referenced_column": nil, "referenced_column_resolved": true, "dependency": dependency}
}
func TestStructurePureSourceCoverageAndCrosslinks(t *testing.T) {
	s := structureFixture()
	if !structureRecordsValid(s) {
		t.Fatal("complete invented source-shaped fixture refused")
	}
	if len(structureExpectedKeys) != 18 || len(structureExpectedChecks) != 18 {
		t.Fatal("source tables")
	}
	keys, checks, nn := 0, 0, 0
	for _, r := range s["constraints"] {
		switch stringCell(r, "kind") {
		case "c":
			checks++
		case "n":
			nn++
		default:
			keys++
		}
	}
	if keys != 70 || checks != 98 || nn != 142 || len(s["triggers"]) != 116 || len(s["indexes"]) != 43 {
		t.Fatal("literal source coverage oracle")
	}
}
func TestStructurePureDriftRefusal(t *testing.T) {
	for _, fault := range []string{"fk_operator", "key_order", "nn_missing", "index_same_count", "ri_slot", "extension", "unresolved", "cycle", "extra_field", "denial", "typed_null", "deparse_overflow"} {
		t.Run(fault, func(t *testing.T) {
			s := structureFixture()
			switch fault {
			case "fk_operator":
				for _, r := range s["constraints"] {
					if text(r["kind"], "f") {
						r["keys"].([]any)[0].(map[string]any)["pf_name"] = "<>"
						break
					}
				}
			case "key_order":
				for _, r := range s["constraints"] {
					k := r["keys"].([]any)
					if text(r["kind"], "p") && len(k) > 1 {
						k[0], k[1] = k[1], k[0]
						break
					}
				}
			case "nn_missing":
				for i, r := range s["constraints"] {
					if text(r["kind"], "n") {
						s["constraints"] = append(s["constraints"][:i], s["constraints"][i+1:]...)
						break
					}
				}
			case "index_same_count":
				s["indexes"][0]["name"] = "aervium_audit.substitute"
			case "ri_slot":
				s["triggers"][0]["function"] = "RI_FKey_check_ins"
				s["triggers"][0]["bits"] = int64(5)
				s["triggers"][0]["relation"] = "aervium_audit.audit_event"
			case "extension":
				s["dependencies"][0]["dependency"] = "e"
			case "unresolved":
				s["dependencies"][0]["referenced_object"] = nil
			case "cycle":
				s["dependencies"] = append(s["dependencies"], structureFixtureDependency("relation", "aervium_audit.audit_event", "relation", "aervium_audit.export_state", "n"), structureFixtureDependency("relation", "aervium_audit.export_state", "relation", "aervium_audit.audit_event", "n"))
			case "extra_field":
				s["indexes"][0]["extra"] = false
			case "denial":
				s["denials"][0]["forbidden_structure"] = true
			case "typed_null":
				s["constraints"][0]["validated"] = nil
			case "deparse_overflow":
				for _, r := range s["constraints"] {
					if text(r["kind"], "c") {
						r["definition_hex"] = strings.Repeat("41", 8193)
						break
					}
				}
			}
			if structureRecordsValid(s) {
				t.Fatal("drift admitted")
			}
		})
	}
}

type structureSession struct {
	rows          []*fakeRows
	query, closes int
	contexts      []context.Context
	hook          func(int)
	queryErr      error
}

func (s *structureSession) Query(ctx context.Context, sql string) (Rows, error) {
	i := s.query
	s.query++
	s.contexts = append(s.contexts, ctx)
	if i >= len(s.rows) || sql != structureQuerySpecs()[i].sql || i > 0 && s.rows[i-1].closes != 1 {
		return nil, errScopePrivate
	}
	if s.hook != nil {
		s.hook(i)
	}
	return s.rows[i], s.queryErr
}
func (s *structureSession) Close() error { s.closes++; return nil }
func structureSessionFixture() *structureSession {
	all := structureFixture()
	groups := make([][]map[string]any, 10)
	groups[0] = all["constraints"]
	groups[2] = all["indexes"]
	groups[4] = all["generated"]
	groups[6] = all["triggers"]
	groups[7] = all["dependencies"]
	groups[9] = all["denials"]
	for _, pair := range []struct {
		parent, child int
		field         string
	}{{0, 1, "keys"}, {2, 3, "keys"}, {4, 5, "columns"}} {
		for _, p := range groups[pair.parent] {
			for _, v := range p[pair.field].([]any) {
				groups[pair.child] = append(groups[pair.child], v.(map[string]any))
			}
		}
	}
	s := &structureSession{}
	for i, q := range structureQuerySpecs() {
		r := &fakeRows{names: append([]string(nil), q.columns...)}
		for _, m := range groups[i] {
			row := make([]any, len(q.columns))
			for j, n := range q.columns {
				row[j] = m[n]
			}
			r.data = append(r.data, row)
		}
		s.rows = append(s.rows, r)
	}
	return s
}
func TestStructurePureCollectionOwnership(t *testing.T) {
	s := structureSessionFixture()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r, e := collectStructureRecords(ctx, s)
	if e != nil || !structureRecordsValid(r) || s.query != 10 || s.closes != 0 {
		t.Fatalf("collection: %v, queries %d", e, s.query)
	}
	for i, rows := range s.rows {
		if rows.closes != 1 || s.contexts[i] != ctx {
			t.Fatal("renewed budget or wrong result cleanup")
		}
	}
}
func TestStructurePureCleanupCancellationAndTypedBounds(t *testing.T) {
	for _, fault := range []string{"query", "close", "after_close", "cancel", "overflow", "array", "orphan", "columns"} {
		t.Run(fault, func(t *testing.T) {
			s := structureSessionFixture()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			want := ErrObservation
			switch fault {
			case "query":
				s.queryErr = errScopePrivate
				want = ErrQuery
			case "close":
				s.rows[0].closeErr = errScopePrivate
				want = ErrCleanup
			case "after_close":
				s.rows[0].afterCloseErr = errScopePrivate
				want = ErrQuery
			case "cancel":
				s.hook = func(int) { cancel() }
				want = ErrQuery
			case "overflow":
				row := s.rows[0].data[0]
				s.rows[0].data = make([][]any, 513)
				for i := range s.rows[0].data {
					s.rows[0].data[i] = row
				}
			case "array":
				s.rows[0].data[0][0] = []any{"bad"}
			case "orphan":
				s.rows[1].data[0][1] = "absent"
			case "columns":
				s.rows[0].names[0] = "substitute"
			}
			r, e := collectStructureRecords(ctx, s)
			if r != nil || e != want || s.closes != 0 || s.rows[0].closes != 1 {
				t.Fatalf("%v result=%v", e, r != nil)
			}
		})
	}
}
func TestStructurePureFixedQueryBudgets(t *testing.T) {
	for i, q := range structureQuerySpecs() {
		spec, ok := q.spec()
		if !ok || spec.MaxRows > 4097 || !strings.Contains(q.sql, "LIMIT ") {
			t.Fatalf("query %d invalid framing profile", i)
		}
		if strings.Contains(q.sql, "pg_get_constraintdef") || strings.Contains(q.sql, "pg_get_expr") {
			if !strings.Contains(q.sql, "convert_to") || !strings.Contains(q.sql, "octet_length") {
				t.Fatal("unbounded deparse")
			}
		}
	}
	if len(structureQuerySpecs()) != 10 {
		t.Fatal("fixed sequence changed")
	}
}

func TestStructurePureGeneratedToastAndEssentialEdges(t *testing.T) {
	s := structureFixture()
	parent := "aervium_audit.audit_event"
	var g map[string]any
	for _, r := range s["generated"] {
		if text(r["parent"], parent) {
			g = r
		}
	}
	if g == nil {
		t.Fatal("missing parent")
	}
	g["present"] = true
	g["schema"] = "pg_toast"
	g["owner"] = "aervium_storage_owner"
	g["kind"] = "t"
	g["persistence"] = "p"
	g["access_method"] = "heap"
	g["attribute_count"] = int64(3)
	for _, f := range []string{"unique_parent", "plain", "no_options", "default_tablespace", "no_features"} {
		g[f] = true
	}
	cols := []any{}
	for i, n := range []string{"chunk_id", "chunk_seq", "chunk_data"} {
		cols = append(cols, map[string]any{"relation": "toast:" + parent, "ordinal": int64(i + 1), "name": n, "type_schema": "pg_catalog", "type": []string{"oid", "int4", "bytea"}[i], "not_null": false, "storage": "p", "default_compression": true, "plain": true})
	}
	g["columns"] = cols
	s["indexes"] = append(s["indexes"], structureFixtureIndex("toast-index:"+parent, "toast:"+parent, []string{"chunk_id", "chunk_seq"}, true, true, true))
	s["dependencies"] = append(s["dependencies"], structureFixtureDependency("relation", "toast:"+parent, "relation", parent, "i"))
	if !structureRecordsValid(s) {
		t.Fatal("source-defined TOAST slots refused")
	}
	s["dependencies"] = s["dependencies"][:len(s["dependencies"])-1]
	if structureRecordsValid(s) {
		t.Fatal("missing internal TOAST edge admitted")
	}
	for _, fault := range []string{"row", "array", "index", "trigger"} {
		t.Run(fault, func(t *testing.T) {
			s := structureFixture()
			for i, d := range s["dependencies"] {
				kind := stringCell(d, "kind")
				key := stringCell(d, "object")
				if fault == "row" && kind == "type" && strings.HasPrefix(key, "row:") || fault == "array" && kind == "type" && strings.HasPrefix(key, "array:") || fault == "index" && kind == "index" || fault == "trigger" && kind == "trigger" {
					s["dependencies"] = append(s["dependencies"][:i], s["dependencies"][i+1:]...)
					break
				}
			}
			if structureRecordsValid(s) {
				t.Fatal("essential edge removed")
			}
		})
	}
}

func TestStructurePureAssembledAbsentToastCanonical(t *testing.T) {
	s := structureSessionFixture()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r, e := collectStructureRecords(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	root := map[string]any{}
	for f, records := range r {
		a := []any{}
		for _, record := range records {
			a = append(a, record)
		}
		root[f] = a
	}
	if _, e := catalogbytes.Encode(root, catalogbytes.Limits{Bytes: 4 * 1024 * 1024, Depth: 9, Nodes: 262144, Container: 4096, String: 32768}); e != nil {
		t.Fatal("absent generated source cannot encode", e)
	}
}
