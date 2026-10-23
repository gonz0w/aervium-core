// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Invented public catalog metadata only; never a native/profile fixture.
func privilegePureFixture() map[string][]map[string]any {
	all := map[string][]map[string]any{}
	for _, f := range privilegeFamilies {
		all[f] = nil
	}
	addType := func(kind, n, schema string) {
		r := map[string]any{"kind": kind, "name": n, "schema": schema, "owner": "aervium_storage_owner", "type_kind": "b", "category": "A", "preferred": false, "defined": true, "length": int64(-1), "by_value": false, "alignment": "d", "storage": "x", "delimiter": ",", "not_null": false, "type_modifier": int64(-1), "dimensions": int64(0), "base_absent": true, "base_schema": nil, "base_name": nil, "relation_absent": true, "relation_schema": nil, "relation_name": nil, "element_absent": true, "element_schema": nil, "element_name": nil, "array_absent": true, "array_schema": nil, "array_name": nil, "collation_absent": true, "collation_schema": nil, "collation": nil, "default_absent": true, "parsed_default_absent": true, "acl_default": true, "acl_empty": nil}
		switch kind {
		case "row":
			r["type_kind"], r["category"], r["relation_absent"], r["relation_schema"], r["relation_name"], r["array_absent"], r["array_schema"], r["array_name"], r["acl_default"], r["acl_empty"] = "c", "C", false, schema, n, false, schema, n, false, false
		case "array":
			r["element_absent"], r["element_schema"], r["element_name"] = false, schema, n
		case "builtin":
			r["owner"] = "postgres"
			r["category"] = map[string]string{"bool": "B", "int2": "N", "int4": "N", "int8": "N", "bytea": "U", "text": "S", "record": "P", "oid": "N"}[n]
			if n == "record" {
				r["type_kind"] = "p"
			}
			r["array_absent"], r["array_schema"], r["array_name"] = false, schema, n
			if n == "text" {
				r["collation_absent"], r["collation_schema"], r["collation"] = false, "pg_catalog", "default"
			}
		}
		all["types"] = append(all["types"], r)
		for _, use := range privilegeTypeUses {
			link := map[string]any{"kind": kind, "name": n, "use": use, "absent": true, "function_schema": nil, "function_name": nil, "arguments_hex": nil, "input_count": nil, "arguments": nil, "arguments_resolved": nil, "result_schema": nil, "result_name": nil, "function_kind": nil, "security_definer": nil}
			if use == "input" || use == "output" {
				link["absent"], link["function_schema"], link["function_name"], link["arguments_hex"], link["result_schema"], link["result_name"], link["function_kind"], link["security_definer"] = false, "pg_catalog", "invented_metadata_only", "", "pg_catalog", "cstring", "f", false
			}
			if flag(link["absent"], false) {
				link["input_count"], link["arguments"], link["arguments_resolved"] = int64(0), "", true
			}
			all["type_functions"] = append(all["type_functions"], link)
		}
	}
	for n, s := range tables {
		addType("row", n, s)
		addType("array", n, s)
	}
	for _, n := range privilegeBuiltinTypes {
		addType("builtin", n, "pg_catalog")
	}
	for _, n := range []string{"C", "default"} {
		r := map[string]any{"schema": "pg_catalog", "name": n, "owner": "postgres", "provider": "c", "deterministic": true, "encoding": int64(-1)}
		if n == "default" {
			r["provider"] = "d"
		}
		for _, s := range []string{"collcollate", "collctype", "colllocale", "collicurules", "collversion", "actual_version"} {
			r[s+"_absent"], r[s+"_hex"] = true, nil
		}
		all["collations"] = append(all["collations"], r)
	}
	objects := privilegeExpectedObjects()
	for _, o := range objects {
		var empty any = false
		if o.defaultACL {
			empty = nil
		}
		all["acl_objects"] = append(all["acl_objects"], map[string]any{"kind": o.kind, "schema": o.schema, "name": o.name, "subname": o.subname, "owner": o.owner, "acl_default": o.defaultACL, "acl_empty": empty})
	}
	for key := range privilegeExpectedEntries(objects) {
		p := strings.Split(key, "/")
		var grantee any = p[5]
		if p[5] == "PUBLIC" {
			grantee = nil
		}
		all["acl_entries"] = append(all["acl_entries"], map[string]any{"kind": p[0], "schema": p[1], "name": p[2], "subname": p[3], "grantor": p[4], "is_public": p[5] == "PUBLIC", "grantee": grantee, "privilege": p[6], "grantable": false})
	}
	for table, schema := range tables {
		for _, role := range privilegeRoles {
			for _, perm := range privilegeTableNames {
				all["table_rights"] = append(all["table_rights"], map[string]any{"schema": schema, "name": table, "role": role, "privilege": perm, "allowed": privilegeTableAllowed(table, role, perm), "grantable": role == "aervium_storage_owner"})
			}
			for _, c := range relationExpectedColumns(table) {
				for _, perm := range privilegeColumnNames {
					all["column_rights"] = append(all["column_rights"], map[string]any{"schema": schema, "name": table, "column": c.name, "role": role, "privilege": perm, "allowed": privilegeTableAllowed(table, role, perm) || perm == "UPDATE" && privilegeIn(c.name, privilegeUpdates(table, role)), "grantable": role == "aervium_storage_owner"})
				}
			}
		}
	}
	for _, o := range objects {
		if o.kind == "column" || o.kind == "table" {
			continue
		}
		perms := []string{"USAGE"}
		switch o.kind {
		case "database":
			perms = []string{"CONNECT", "CREATE", "TEMPORARY"}
		case "schema":
			perms = []string{"USAGE", "CREATE"}
		case "function":
			perms = []string{"EXECUTE"}
		}
		for _, role := range privilegeRoles {
			for _, perm := range perms {
				r := map[string]any{"kind": o.kind, "schema": o.schema, "name": o.name, "role": role, "privilege": perm, "allowed": false, "grantable": false}
				for _, allowed := range []bool{false, true} {
					for _, grant := range []bool{false, true} {
						r["allowed"], r["grantable"] = allowed, grant
						if privilegeObjectRightValid(r) {
							goto found
						}
					}
				}
				panic("missing synthetic matrix case")
			found:
				all["object_rights"] = append(all["object_rights"], r)
			}
		}
	}
	for _, creator := range []string{"aervium_storage_owner", "aervium_bookkeeping_executor"} {
		for _, class := range []string{"f", "T"} {
			all["defaults"] = append(all["defaults"], map[string]any{"creator": creator, "is_global": true, "schema": nil, "class": class, "acl_default": false, "acl_length": int64(1)})
			perm := "EXECUTE"
			if class == "T" {
				perm = "USAGE"
			}
			all["default_entries"] = append(all["default_entries"], map[string]any{"creator": creator, "is_global": true, "schema": nil, "class": class, "grantor": creator, "is_public": false, "grantee": creator, "privilege": perm, "grantable": false})
		}
	}
	return all
}
func TestPrivilegePureCompleteAndDrift(t *testing.T) {
	all := privilegePureFixture()
	if len(all["acl_entries"]) != 344 {
		t.Fatalf("independent source grant cardinality: %d", len(all["acl_entries"]))
	}
	if !privilegeRecordsValid(all) {
		t.Fatal("source-shaped synthetic records rejected")
	}
	cases := []struct {
		name, family, field string
		value               any
	}{
		{"table whole-update", "table_rights", "allowed", true},
		{"grant option", "acl_entries", "grantable", true},
		{"unknown class", "defaults", "class", "S"},
		{"per-schema default", "defaults", "is_global", false},
		{"public default", "default_entries", "is_public", true},
		{"unresolved builtin", "type_functions", "function_schema", nil},
		{"type null-default", "types", "default_absent", false},
		{"array element relink", "types", "element_schema", "public"},
		{"unknown collation provider", "collations", "provider", "x"},
		{"over-cap actual version", "collations", "actual_version_hex", strings.Repeat("00", 4097)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := privilegePureFixture()
			r := a[tc.family][0]
			if tc.name == "table whole-update" {
				for _, candidate := range a[tc.family] {
					if text(candidate["role"], "aervium_runtime") && text(candidate["privilege"], "UPDATE") {
						r = candidate
						break
					}
				}
			}
			if tc.name == "unresolved builtin" {
				for _, candidate := range a[tc.family] {
					if flag(candidate["absent"], false) {
						r = candidate
						break
					}
				}
			}
			if tc.name == "array element relink" {
				for _, candidate := range a[tc.family] {
					if text(candidate["kind"], "array") {
						r = candidate
						break
					}
				}
			}
			r[tc.field] = tc.value
			if privilegeRecordsValid(a) {
				t.Fatal("drift accepted")
			}
		})
	}
	qualified := privilegePureFixture()
	for _, r := range qualified["type_functions"] {
		if flag(r["absent"], false) {
			r["input_count"], r["arguments"] = int64(1), "text"
			break
		}
	}
	if privilegeRecordsValid(qualified) {
		t.Fatal("unqualified input-type identity admitted")
	}
	a := privilegePureFixture()
	a["collations"][0]["actual_version_absent"], a["collations"][0]["actual_version_hex"] = false, "ff"
	if privilegeRecordsValid(a) {
		t.Fatal("invalid UTF-8 locale admitted")
	}
	for _, family := range privilegeFamilies {
		t.Run("missing-or-extra-"+family, func(t *testing.T) {
			a := privilegePureFixture()
			if len(a[family]) == 0 {
				a[family] = []map[string]any{{"forbidden": true}}
			} else {
				a[family] = append(a[family], a[family][0])
			}
			if privilegeRecordsValid(a) {
				t.Fatal("duplicate/overflow accepted")
			}
		})
	}
}

// Independent public SQL grant oracle. No production expected-grant helper is
// used to decide the admitted INSERT/DELETE or column UPDATE sets here.
func TestPrivilegePureGrantMatrix(t *testing.T) {
	runtimeInsert := strings.Fields("object_lifetime live_principal inline_policy trust_binding live_credential credential_secret audit_event")
	runtimeDelete := strings.Fields("live_principal inline_policy trust_binding live_credential credential_secret")
	updates := map[string]string{"account_anchor": "singleton", "account_state": "allocation_floor", "live_principal": "trust_document trust_size policy_contract binding_contract", "inline_policy": "document semantic_size policy_contract", "live_credential": "status", "export_state": "last_sequence exported_through pending_records pending_bytes"}
	for table := range tables {
		for _, role := range []string{"aervium_runtime", "aervium_migrator"} {
			for _, perm := range privilegeTableNames {
				want := perm == "SELECT" || perm == "INSERT" && (privilegeIn(table, runtimeInsert) || role == "aervium_migrator" && table != "installation") || perm == "DELETE" && (privilegeIn(table, runtimeDelete) || role == "aervium_migrator" && table == "live_secret")
				if privilegeTableAllowed(table, role, perm) != want {
					t.Fatalf("%s %s %s", table, role, perm)
				}
			}
			want := updates[table]
			if role == "aervium_migrator" {
				switch table {
				case "account_state":
					want = "allocation_floor active_wrapping_key_id"
				case "credential_secret", "live_secret":
					want = "wrapping_key_id envelope"
				case "active_state":
					want = "ca_record_id leaf_record_id cursor_record_id"
				}
			}
			if !equalStrings(privilegeUpdates(table, role), strings.Fields(want)) {
				t.Fatalf("column update %s %s", table, role)
			}
		}
	}
	// NULL raw array ACL has a PUBLIC default tuple but conveys no independently
	// usable row/array grant to any login: PG resolves it through the element.
	if !privilegeIn("oid", privilegeBuiltinTypes) {
		t.Fatal("generated TOAST chunk_id type root missing")
	}
	for _, kind := range []string{"row", "array"} {
		r := map[string]any{"kind": kind, "schema": "aervium_bookkeeping", "name": "account_anchor", "role": "aervium_runtime", "privilege": "USAGE", "allowed": false, "grantable": false}
		if !privilegeObjectRightValid(r) {
			t.Fatal("array element denial lost")
		}
		r["allowed"] = true
		if privilegeObjectRightValid(r) {
			t.Fatal("NULL array interpreted as independent PUBLIC permission")
		}
	}
}

type privilegePureSession struct {
	rows          []*fakeRows
	calls, closes int
	contexts      []context.Context
	queryError    int
}

func (s *privilegePureSession) Query(ctx context.Context, sql string) (Rows, error) {
	i := s.calls
	s.calls++
	if i >= len(s.rows) || sql != privilegeQuerySpecs()[i].sql || i > 0 && s.rows[i-1].closes != 1 {
		return nil, errScopePrivate
	}
	s.contexts = append(s.contexts, ctx)
	if i == s.queryError {
		return s.rows[i], errScopePrivate
	}
	return s.rows[i], nil
}
func (s *privilegePureSession) Close() error { s.closes++; return nil }
func privilegePureRows() *privilegePureSession {
	a := privilegePureFixture()
	s := &privilegePureSession{queryError: -1}
	for i, f := range privilegeFamilies {
		r := &fakeRows{names: privilegeColumns[i]}
		for _, record := range a[f] {
			cells := make([]any, len(r.names))
			for j, n := range r.names {
				cells[j] = record[n]
			}
			r.data = append(r.data, cells)
		}
		s.rows = append(s.rows, r)
	}
	return s
}
func TestPrivilegePureOriginalContextCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s := privilegePureRows()
	if _, e := collectPrivilegeRecords(ctx, s); e != nil {
		t.Fatal(e)
	}
	if s.closes != 0 || s.calls != 11 {
		t.Fatal("outer session custody changed")
	}
	for i, r := range s.rows {
		if r.closes != 1 || s.contexts[i] != ctx {
			t.Fatal("rows/context ownership changed")
		}
	}
	for i := range privilegeFamilies {
		t.Run(privilegeFamilies[i], func(t *testing.T) {
			s := privilegePureRows()
			s.queryError = i
			if _, e := collectPrivilegeRecords(ctx, s); e == nil || s.closes != 0 || s.calls != i+1 || s.rows[i].closes != 1 {
				t.Fatal("failed query not closed, or later query/session touched")
			}
		})
	}
	s = privilegePureRows()
	s.rows[0].closeErr = errScopePrivate
	if out, e := collectPrivilegeRecords(ctx, s); e != ErrCleanup || out != nil || s.calls != 1 {
		t.Fatal("uncertain row cleanup accepted")
	}
	s = privilegePureRows()
	s.rows[0].closeHook = cancel
	if _, e := collectPrivilegeRecords(ctx, s); e == nil || s.calls != 1 {
		t.Fatal("canceled original renewed")
	}
}
func TestPrivilegePureFixedScalarQueries(t *testing.T) {
	specs := privilegeQuerySpecs()
	if len(specs) != 11 {
		t.Fatal("query sequence")
	}
	seen := map[string]bool{}
	for _, spec := range specs {
		q, ok := spec.spec()
		if !ok || q.SQL == "" || seen[q.SQL] {
			t.Fatal("unsafe scalar framing")
		}
		seen[q.SQL] = true
		if strings.Contains(q.SQL, "pg_authid AS") || strings.Contains(q.SQL, "SET ROLE") || strings.Contains(q.SQL, "pg_get_expr") {
			t.Fatal("unexpected privilege or expression execution")
		}
		for _, c := range q.Columns {
			if c.OID != 16 && c.OID != 20 && c.OID != 25 {
				t.Fatal("non-scalar wire")
			}
		}
	}
	for _, q := range []string{privilegeTypesSQL, privilegeTypeFunctionsSQL} {
		if !strings.Contains(q, "t.typarray") || !strings.Contains(q, "a.typelem") && q == privilegeTypesSQL {
			t.Fatal("array linkage missing")
		}
	}
	// Foreign database role dependencies must enter the denial inventory; their
	// coincident OIDs must never satisfy the current database object allowlist.
	denialGuard := "AND NOT (d.dbid IN (0,(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())) AND ("
	if !strings.Contains(privilegeOutsideSQL, denialGuard) || strings.Count(privilegeOutsideSQL, "d.dbid") != 1 {
		t.Fatal("foreign database ACL dependency hidden or local OID alias admitted")
	}
	if strings.Contains(strings.Split(privilegeOutsideSQL, "FROM")[0], "objid") || !strings.HasPrefix(privilegeOutsideSQL, "SELECT true AS forbidden") {
		t.Fatal("out-of-scope identities returned")
	}
	if !strings.Contains(privilegeCollationsSQL, "pg_catalog.pg_collation_actual_version") || !strings.Contains(privilegeOutsideSQL, "d.deptype IN ('a','i','r')") {
		t.Fatal("source family incomplete")
	}
}
