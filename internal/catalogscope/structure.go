// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	_ "embed"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Catalog layouts are pinned to PostgreSQL REL_18_6 pg_constraint.h,
// pg_index.h, pg_trigger.h and pg_depend.h. See catalog-structure-source-v1.md.
// These engineering caps are not an admitted installed catalog baseline.
//
//go:embed queries/g00.sql
var structureConstraintsSQL string

//go:embed queries/g01.sql
var structureConstraintKeysSQL string

//go:embed queries/g02.sql
var structureIndexesSQL string

//go:embed queries/g03.sql
var structureIndexKeysSQL string

//go:embed queries/g04.sql
var structureGeneratedSQL string

//go:embed queries/g05.sql
var structureGeneratedColumnsSQL string

//go:embed queries/g06.sql
var structureTriggersSQL string

//go:embed queries/g07.sql
var structureOutgoingSQL string

//go:embed queries/g08.sql
var structureIncomingSQL string

//go:embed queries/g09.sql
var structureDenialsSQL string

var structureColumns = [][]string{
	strings.Fields("relation name kind deferrable deferred enforced validated is_local inheritance_count no_inherit period no_domain no_parent no_exclusion no_delete_set backing_index referenced_relation update_action delete_action match key_count keys_well_formed foreign_arrays_valid definition_hex expression_absent namespace_linked"),
	strings.Fields("relation name ordinal column_name type_schema type referenced_column referenced_type_schema referenced_type pf_schema pf_name pf_left_schema pf_left pf_right_schema pf_right pp_schema pp_name pp_left_schema pp_left pp_right_schema pp_right ff_schema ff_name ff_left_schema ff_left ff_right_schema ff_right"),
	strings.Fields("name relation generated schema owner kind persistence access_method attribute_count key_count unique nulls_not_distinct primary exclusion immediate clustered valid check_xmin ready live replica_identity no_options default_tablespace arrays_valid expressions_hex predicate_hex expressions_absent predicate_absent attribute_catalog_valid acl_default acl_empty"),
	strings.Fields("name ordinal column_name expression type_schema type opclass_schema opclass opfamily_schema opfamily input_type_schema input_type opclass_method opfamily_method opclass_default key_type_absent key_type_schema key_type collation_absent collation_schema collation options descending nulls_first attribute_name storage attribute_plain layout_matches_type"),
	strings.Fields("parent present schema owner kind persistence access_method attribute_count unique_parent plain no_options default_tablespace no_features acl_default acl_empty"),
	strings.Fields("relation ordinal name type_schema type not_null storage default_compression plain"),
	strings.Fields("relation referenced_relation constraint function_schema function function_signature bits enabled internal deferrable deferred no_parent no_args no_columns no_when no_transition backing_index"),
	strings.Fields("kind object column_name column_resolved referenced_kind referenced_object referenced_column referenced_column_resolved dependency"),
	strings.Fields("kind object column_name column_resolved referenced_kind referenced_object referenced_column referenced_column_resolved dependency"),
	[]string{"forbidden_structure"},
}

func structureQuerySpecs() []sourceQuery {
	sql := []string{structureConstraintsSQL, structureConstraintKeysSQL, structureIndexesSQL, structureIndexKeysSQL, structureGeneratedSQL, structureGeneratedColumnsSQL, structureTriggersSQL, structureOutgoingSQL, structureIncomingSQL, structureDenialsSQL}
	ints := []string{"inheritance_count key_count", "ordinal", "attribute_count key_count", "ordinal options", "attribute_count", "ordinal", "bits", "", "", ""}
	bools := []string{"deferrable deferred enforced validated is_local no_inherit period no_domain no_parent no_exclusion no_delete_set keys_well_formed foreign_arrays_valid expression_absent namespace_linked", "", "generated unique nulls_not_distinct primary exclusion immediate clustered valid check_xmin ready live replica_identity no_options default_tablespace arrays_valid expressions_absent predicate_absent attribute_catalog_valid acl_default acl_empty", "expression opclass_default key_type_absent collation_absent descending nulls_first attribute_plain layout_matches_type", "present unique_parent plain no_options default_tablespace no_features acl_default acl_empty", "not_null default_compression plain", "function_signature internal deferrable deferred no_parent no_args no_columns no_when no_transition", "column_resolved referenced_column_resolved", "column_resolved referenced_column_resolved", "forbidden_structure"}
	caps := []int{513, 4097, 257, 4097, 19, 55, 513, 2049, 2049, 1}
	out := make([]sourceQuery, len(sql))
	for i, q := range sql {
		widths := make([]int, len(structureColumns[i]))
		for j, n := range structureColumns[i] {
			switch n {
			case "definition_hex", "expressions_hex", "predicate_hex":
				widths[j] = 16384
			case "object", "referenced_object":
				widths[j] = 2048
			case "relation", "referenced_relation", "backing_index", "parent", "constraint":
				widths[j] = 512
			case "name":
				if i == 2 || i == 3 {
					widths[j] = 256
				}
			}
		}
		out[i] = sourceQuery{sql: q, columns: append([]string(nil), structureColumns[i]...), types: sourceKinds(structureColumns[i], ints[i], bools[i]), widths: widths, rows: caps[i]}
	}
	return out
}

// Owns every returned Rows but never Session. All ten queries share the original
// attempt unchanged. No output exists until typed semantic and cross-link checks.
func collectStructureRecords(ctx context.Context, s Session) (map[string][]map[string]any, error) {
	var rows [10][]map[string]any
	for i, q := range structureQuerySpecs() {
		cap := q.rows - 1
		if i == 9 {
			cap = 1
		}
		r, e := relationRead(ctx, s, q.sql, q.columns, cap)
		if e != nil {
			return nil, e
		}
		for _, record := range r {
			if !structureScalarFields(record, q) {
				return nil, ErrObservation
			}
		}
		rows[i] = r
	}
	out := map[string][]map[string]any{"constraints": rows[0], "indexes": rows[2], "generated": rows[4], "triggers": rows[6], "dependencies": append(rows[7], rows[8]...), "denials": rows[9]}
	for _, join := range []struct {
		parents, children          []map[string]any
		parentKey, childKey, field string
	}{{rows[0], rows[1], "name", "name", "keys"}, {rows[2], rows[3], "name", "name", "keys"}, {rows[4], rows[5], "parent", "relation", "columns"}} {
		for _, p := range join.parents {
			children := []any{}
			for _, c := range join.children {
				match := p[join.parentKey] == c[join.childKey]
				if join.field == "keys" && join.parentKey == "name" && join.childKey == "name" && p["relation"] != nil && c["relation"] != nil {
					match = match && p["relation"] == c["relation"]
				}
				if join.field == "columns" {
					match = "toast:"+stringCell(p, "parent") == c["relation"]
				}
				if match {
					children = append(children, c)
				}
			}
			sort.Slice(children, func(i, j int) bool {
				a, _ := children[i].(map[string]any)["ordinal"].(int64)
				b, _ := children[j].(map[string]any)["ordinal"].(int64)
				return a < b
			})
			p[join.field] = children
		}
	}
	// Orphans cannot be hidden while assembling nested records.
	counts := []int{0, 0, 0}
	for i, f := range []string{"constraints", "indexes", "generated"} {
		field := "keys"
		if i == 2 {
			field = "columns"
		}
		for _, p := range out[f] {
			counts[i] += len(p[field].([]any))
		}
	}
	if counts[0] != len(rows[1]) || counts[1] != len(rows[3]) || counts[2] != len(rows[5]) {
		return nil, ErrObservation
	}
	if !structureRecordsValid(out) {
		return nil, ErrObservation
	}
	for family, records := range out {
		sort.Slice(records, func(i, j int) bool { return structureKey(family, records[i]) < structureKey(family, records[j]) })
	}
	if !live(ctx) {
		return nil, ErrQuery
	}
	return out, nil
}
func structureKey(family string, r map[string]any) string {
	switch family {
	case "constraints":
		return stringCell(r, "relation") + "/" + stringCell(r, "name")
	case "indexes":
		return stringCell(r, "name")
	case "generated":
		return stringCell(r, "parent")
	case "triggers":
		return stringCell(r, "constraint") + "/" + stringCell(r, "relation") + "/" + stringCell(r, "referenced_relation") + "/" + stringCell(r, "function") + "/" + strconv.FormatInt(intCell(r, "bits"), 10)
	case "dependencies":
		return stringCell(r, "kind") + "/" + stringCell(r, "object") + "/" + stringCell(r, "column_name") + "/" + stringCell(r, "referenced_kind") + "/" + stringCell(r, "referenced_object") + "/" + stringCell(r, "referenced_column") + "/" + stringCell(r, "dependency")
	default:
		return "denials"
	}
}
func stringCell(r map[string]any, k string) string { s, _ := r[k].(string); return s }
func intCell(r map[string]any, k string) int64     { n, _ := r[k].(int64); return n }
func structureTable(v any) string {
	s, _ := v.(string)
	for n, ns := range tables {
		if s == ns+"."+n {
			return n
		}
	}
	return ""
}
func structureIdentifier(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) < 1 || len(s) > 63 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
func structureHex(v any, absent bool) bool {
	if absent {
		return v == nil
	}
	s, ok := v.(string)
	if !ok || len(s) == 0 || len(s) > 16384 || len(s)%2 != 0 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && hex.EncodeToString(b) == s && utf8.Valid(b) && !strings.ContainsRune(string(b), 0)
}
func structureFields(r map[string]any, index int, extra string) bool {
	if len(r) != len(structureColumns[index])+boolInt(extra != "") {
		return false
	}
	for _, n := range structureColumns[index] {
		if _, ok := r[n]; !ok {
			return false
		}
	}
	if extra != "" {
		_, ok := r[extra].([]any)
		return ok
	}
	return true
}
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Independent typed boundary also protects the private synthetic Session seam;
// native framing is not a reason to accept arrays, coercions or oversized cells.
func structureScalarFields(r map[string]any, q sourceQuery) bool {
	if len(r) != len(q.columns) {
		return false
	}
	for i, n := range q.columns {
		v, ok := r[n]
		if !ok {
			return false
		}
		if v == nil {
			continue
		}
		switch q.types[i] {
		case 's':
			s, ok := v.(string)
			max := 63
			if i < len(q.widths) && q.widths[i] > 0 {
				max = q.widths[i]
			}
			if !ok || len(s) > max {
				return false
			}
		case 'b':
			if _, ok := v.(bool); !ok {
				return false
			}
		case 'i':
			if _, ok := v.(int64); !ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}
