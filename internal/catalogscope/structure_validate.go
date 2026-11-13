// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import "strings"

func structureConstraintValid(r map[string]any) bool {
	if !structureFields(r, 0, "keys") || structureTable(r["relation"]) == "" || !structureIdentifier(r["name"]) {
		return false
	}
	for _, f := range []string{"enforced", "validated", "is_local", "no_domain", "no_parent", "no_exclusion", "no_delete_set", "keys_well_formed", "foreign_arrays_valid", "namespace_linked"} {
		if !flag(r[f], true) {
			return false
		}
	}
	for _, f := range []string{"deferrable", "deferred", "period"} {
		if !flag(r[f], false) {
			return false
		}
	}
	if _, ok := r["no_inherit"].(bool); !ok {
		return false
	}
	if !functionInt(r, "inheritance_count", 0) {
		return false
	}
	kind := stringCell(r, "kind")
	if !strings.Contains("cpufn", kind) || len(kind) != 1 {
		return false
	}
	keys := r["keys"].([]any)
	n, ok := r["key_count"].(int64)
	if !ok || n < 0 || n > 32 || len(keys) != int(n) {
		return false
	}
	if kind != "c" && len(keys) == 0 {
		return false
	}
	if kind == "n" && len(keys) != 1 {
		return false
	}
	if kind == "c" {
		if !flag(r["expression_absent"], false) || !structureHex(r["definition_hex"], false) {
			return false
		}
	} else if !flag(r["expression_absent"], true) || r["definition_hex"] != nil {
		return false
	}
	if kind == "f" {
		if structureTable(r["referenced_relation"]) == "" || !text(r["update_action"], "a") || !text(r["delete_action"], "a") || !text(r["match"], "s") {
			return false
		}
	} else if r["referenced_relation"] != nil || !text(r["update_action"], " ") || !text(r["delete_action"], " ") || !text(r["match"], " ") {
		return false
	}
	if strings.Contains("puf", kind) {
		if !structureIndexSymbol(r["backing_index"]) {
			return false
		}
	} else if r["backing_index"] != nil {
		return false
	}
	seen := map[string]bool{}
	for i, v := range keys {
		k, ok := v.(map[string]any)
		if !ok || !structureFields(k, 1, "") || !text(k["relation"], stringCell(r, "relation")) || !text(k["name"], stringCell(r, "name")) || !functionInt(k, "ordinal", int64(i+1)) {
			return false
		}
		c := stringCell(k, "column_name")
		typ := structureColumnType(structureTable(r["relation"]), c)
		if typ == "" || seen[c] || !text(k["type_schema"], "pg_catalog") || !text(k["type"], typ) {
			return false
		}
		seen[c] = true
		if kind == "f" {
			ft := structureColumnType(structureTable(r["referenced_relation"]), stringCell(k, "referenced_column"))
			if ft == "" || !text(k["referenced_type_schema"], "pg_catalog") || !text(k["referenced_type"], ft) {
				return false
			}
			for _, p := range []string{"pf", "pp", "ff"} {
				left, right := ft, typ
				if p == "pp" {
					right = ft
				}
				if p == "ff" {
					left = typ
				}
				if !text(k[p+"_schema"], "pg_catalog") || !text(k[p+"_name"], "=") || !text(k[p+"_left_schema"], "pg_catalog") || !text(k[p+"_right_schema"], "pg_catalog") || !text(k[p+"_left"], left) || !text(k[p+"_right"], right) {
					return false
				}
			}
		} else {
			for _, field := range structureColumns[1][6:] {
				if k[field] != nil {
					return false
				}
			}
		}
	}
	return true
}
func structureColumnType(table, column string) string {
	for _, c := range relationExpectedColumns(table) {
		if c.name == column {
			return c.typ
		}
	}
	return ""
}
func structureIndexSymbol(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	if strings.HasPrefix(s, "toast-index:") {
		return structureTable(strings.TrimPrefix(s, "toast-index:")) != ""
	}
	p := strings.Split(s, ".")
	return len(p) == 2 && structureIdentifier(p[1]) && structureSchema(p[0])
}
func structureSchema(s string) bool {
	for _, ns := range tables {
		if ns == s {
			return true
		}
	}
	return false
}
func structureIndexValid(r map[string]any) bool {
	if !structureFields(r, 2, "keys") || !structureIndexSymbol(r["name"]) || !text(r["owner"], "aervium_storage_owner") || !text(r["kind"], "i") || !text(r["persistence"], "p") || !text(r["access_method"], "btree") || !aclShape(r) || !flag(r["acl_default"], true) {
		return false
	}
	generated, ok := r["generated"].(bool)
	if !ok {
		return false
	}
	relation := stringCell(r, "relation")
	if generated {
		if !text(r["schema"], "pg_toast") || !strings.HasPrefix(relation, "toast:") || structureTable(strings.TrimPrefix(relation, "toast:")) == "" || !text(r["name"], "toast-index:"+strings.TrimPrefix(relation, "toast:")) {
			return false
		}
	} else if structureTable(relation) == "" || !text(r["schema"], tables[structureTable(relation)]) || !strings.HasPrefix(stringCell(r, "name"), stringCell(r, "schema")+".") {
		return false
	}
	for _, f := range []string{"unique", "immediate", "valid", "ready", "live", "no_options", "default_tablespace", "arrays_valid", "attribute_catalog_valid"} {
		if !flag(r[f], true) {
			return false
		}
	}
	for _, f := range []string{"nulls_not_distinct", "exclusion", "clustered", "check_xmin", "replica_identity"} {
		if !flag(r[f], false) {
			return false
		}
	}
	if _, ok := r["primary"].(bool); !ok {
		return false
	}
	n, nok := r["attribute_count"].(int64)
	count, cok := r["key_count"].(int64)
	keys := r["keys"].([]any)
	if !nok || !cok || n < 1 || n > 32 || n != count || len(keys) != int(n) {
		return false
	}
	expr, exok := r["expressions_absent"].(bool)
	pred, prok := r["predicate_absent"].(bool)
	if !exok || !prok || !structureHex(r["expressions_hex"], expr) || !structureHex(r["predicate_hex"], pred) {
		return false
	}
	expressions := 0
	for i, v := range keys {
		k, ok := v.(map[string]any)
		if !ok || !structureFields(k, 3, "") || !text(k["name"], stringCell(r, "name")) || !functionInt(k, "ordinal", int64(i+1)) || !text(k["type_schema"], "pg_catalog") || !text(k["opclass_schema"], "pg_catalog") || !text(k["opfamily_schema"], "pg_catalog") || !structureIdentifier(k["opclass"]) || !structureIdentifier(k["opfamily"]) || !text(k["input_type_schema"], "pg_catalog") || !text(k["opclass_method"], "btree") || !text(k["opfamily_method"], "btree") || !flag(k["opclass_default"], true) || !flag(k["key_type_absent"], true) || k["key_type_schema"] != nil || k["key_type"] != nil {
			return false
		}
		typ := stringCell(k, "type")
		if !strings.Contains("|bool|int2|int4|int8|text|bytea|oid|", "|"+typ+"|") || !text(k["input_type"], typ) {
			return false
		}
		if !flag(k["attribute_plain"], true) || !flag(k["layout_matches_type"], true) {
			return false
		}
		expectedStorage := "p"
		if typ == "bytea" || typ == "text" {
			expectedStorage = "x"
		}
		if !text(k["storage"], expectedStorage) {
			return false
		}
		if flag(k["expression"], true) {
			if !text(k["attribute_name"], "lower") {
				return false
			}
		} else if !text(k["attribute_name"], stringCell(k, "column_name")) {
			return false
		}
		expectedOps := typ + "_ops"
		if typ == "int2" || typ == "int4" || typ == "int8" {
			if !text(k["opfamily"], "integer_ops") {
				return false
			}
		} else if !text(k["opfamily"], expectedOps) {
			return false
		}
		if !text(k["opclass"], expectedOps) {
			return false
		}
		expression, ok := k["expression"].(bool)
		if !ok {
			return false
		}
		if expression {
			expressions++
			if k["column_name"] != nil {
				return false
			}
		} else if generated {
			want := []string{"chunk_id", "chunk_seq"}
			if i >= len(want) || !text(k["column_name"], want[i]) {
				return false
			}
		} else if structureColumnType(structureTable(relation), stringCell(k, "column_name")) != typ {
			return false
		}
		if flag(k["collation_absent"], true) {
			if k["collation_schema"] != nil || k["collation"] != nil || typ == "text" {
				return false
			}
		} else if !flag(k["collation_absent"], false) || typ != "text" || !text(k["collation_schema"], "pg_catalog") || !text(k["collation"], "C") {
			return false
		}
		if !functionInt(k, "options", 0) || !flag(k["descending"], false) || !flag(k["nulls_first"], false) {
			return false
		}
	}
	return (expressions == 0) == expr
}
func structureGeneratedValid(r map[string]any) bool {
	if !structureFields(r, 4, "columns") || structureTable(r["parent"]) == "" {
		return false
	}
	present, ok := r["present"].(bool)
	if !ok {
		return false
	}
	cols := r["columns"].([]any)
	if !present {
		if len(cols) != 0 || !flag(r["acl_default"], true) || r["acl_empty"] != nil {
			return false
		}
		for _, n := range structureColumns[4][2:13] {
			if r[n] != nil {
				return false
			}
		}
		return true
	}
	if !text(r["schema"], "pg_toast") || !text(r["owner"], "aervium_storage_owner") || !text(r["kind"], "t") || !text(r["persistence"], "p") || !text(r["access_method"], "heap") || !functionInt(r, "attribute_count", 3) || len(cols) != 3 || !aclShape(r) || !flag(r["acl_default"], true) {
		return false
	}
	for _, f := range []string{"unique_parent", "plain", "no_options", "default_tablespace", "no_features"} {
		if !flag(r[f], true) {
			return false
		}
	}
	for i, v := range cols {
		c, ok := v.(map[string]any)
		if !ok || !structureFields(c, 5, "") || !text(c["relation"], "toast:"+stringCell(r, "parent")) || !functionInt(c, "ordinal", int64(i+1)) || !text(c["name"], []string{"chunk_id", "chunk_seq", "chunk_data"}[i]) || !text(c["type_schema"], "pg_catalog") || !text(c["type"], []string{"oid", "int4", "bytea"}[i]) || !text(c["storage"], "p") || !flag(c["default_compression"], true) || !flag(c["plain"], true) {
			return false
		}
		if !flag(c["not_null"], false) {
			return false
		}
	}
	return true
}
func structureTriggerValid(r map[string]any) bool {
	if !structureFields(r, 6, "") || structureTable(r["relation"]) == "" || structureTable(r["referenced_relation"]) == "" || !text(r["function_schema"], "pg_catalog") || !text(r["enabled"], "O") || !structureIndexSymbol(r["backing_index"]) {
		return false
	}
	for _, f := range []string{"function_signature", "internal", "no_parent", "no_args", "no_columns", "no_when", "no_transition"} {
		if !flag(r[f], true) {
			return false
		}
	}
	for _, f := range []string{"deferrable", "deferred"} {
		if !flag(r[f], false) {
			return false
		}
	}
	want := map[string]int64{"RI_FKey_check_ins": 5, "RI_FKey_check_upd": 17, "RI_FKey_noaction_del": 9, "RI_FKey_noaction_upd": 17}
	bits, ok := want[stringCell(r, "function")]
	return ok && functionInt(r, "bits", bits) && structureConstraintSymbol(r["constraint"])
}
func structureConstraintSymbol(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	p := strings.Split(s, "/")
	return len(p) == 2 && structureTable(p[0]) != "" && structureIdentifier(p[1])
}
func structureDependencyValid(r map[string]any) bool {
	if !structureFields(r, 7, "") || !flag(r["column_resolved"], true) || !flag(r["referenced_column_resolved"], true) {
		return false
	}
	// Extension/partition/unknown edges are observed, never silently discarded.
	if !text(r["dependency"], "n") && !text(r["dependency"], "a") && !text(r["dependency"], "i") {
		return false
	}
	for _, p := range []string{"", "referenced_"} {
		kind := stringCell(r, p+"kind")
		key := stringCell(r, p+"object")
		if len(key) == 0 || len(key) > 2048 {
			return false
		}
		switch kind {
		case "relation":
			if structureTable(key) == "" && (!strings.HasPrefix(key, "toast:") || structureTable(strings.TrimPrefix(key, "toast:")) == "") {
				return false
			}
		case "index":
			if !structureIndexSymbol(key) {
				return false
			}
		case "constraint":
			if !structureConstraintSymbol(key) {
				return false
			}
		case "namespace":
			if !structureSchema(key) {
				return false
			}
		case "type":
			if !strings.HasPrefix(key, "row:") && !strings.HasPrefix(key, "array:") {
				return false
			}
			if structureTable(strings.TrimPrefix(strings.TrimPrefix(key, "row:"), "array:")) == "" {
				return false
			}
		case "function":
			if key != "aervium_bookkeeping.reserve_attempt(pg_catalog.bytea,pg_catalog.bytea,pg_catalog.bytea)" && key != "aervium_bookkeeping.advance_time(pg_catalog.bytea,pg_catalog.bytea,pg_catalog.int8,pg_catalog.int4)" {
				return false
			}
		case "trigger":
			if !strings.Contains(key, "/pg_catalog.RI_FKey_") {
				return false
			}
		case "builtin_type", "builtin_collation", "builtin_function", "builtin_operator", "builtin_opclass", "builtin_opfamily":
			if !strings.HasPrefix(key, "pg_catalog.") {
				return false
			}
		case "builtin_namespace":
			if key != "pg_catalog" && key != "pg_toast" {
				return false
			}
		case "builtin_language":
			if key != "sql" && key != "internal" && key != "c" {
				return false
			}
		default:
			return false
		}
		field := "column_name"
		if p != "" {
			field = "referenced_column"
		}
		if r[field] != nil {
			if kind != "relation" && kind != "index" || !structureIdentifier(r[field]) {
				return false
			}
		}
	}
	return true
}
