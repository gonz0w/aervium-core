// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	_ "embed"
	"encoding/hex"
	"sort"
	"strings"
	"unicode/utf8"
)

// Fixed qualification sources only. No statement is supplied by a caller.
//
//go:embed queries/p00.sql
var privilegeTypesSQL string

//go:embed queries/p01.sql
var privilegeTypeFunctionsSQL string

//go:embed queries/p02.sql
var privilegeCollationsSQL string

//go:embed queries/p03.sql
var privilegeObjectsSQL string

//go:embed queries/p04.sql
var privilegeEntriesSQL string

//go:embed queries/p05.sql
var privilegeTablesSQL string

//go:embed queries/p06.sql
var privilegeColumnsSQL string

//go:embed queries/p07.sql
var privilegeRightsSQL string

//go:embed queries/p08.sql
var privilegeDefaultsSQL string

//go:embed queries/p09.sql
var privilegeDefaultEntriesSQL string

//go:embed queries/p10.sql
var privilegeOutsideSQL string

var privilegeFamilies = []string{"types", "type_functions", "collations", "acl_objects", "acl_entries", "table_rights", "column_rights", "object_rights", "defaults", "default_entries", "outside_grants"}
var privilegeColumns = [][]string{
	strings.Fields("kind name schema owner type_kind category preferred defined length by_value alignment storage delimiter not_null type_modifier dimensions base_absent base_schema base_name relation_absent relation_schema relation_name element_absent element_schema element_name array_absent array_schema array_name collation_absent collation_schema collation default_absent parsed_default_absent acl_default acl_empty"),
	strings.Fields("kind name use absent function_schema function_name arguments_hex input_count arguments arguments_resolved result_schema result_name function_kind security_definer"),
	strings.Fields("schema name owner provider deterministic encoding collcollate_hex collcollate_absent collctype_hex collctype_absent colllocale_hex colllocale_absent collicurules_hex collicurules_absent collversion_hex collversion_absent actual_version_hex actual_version_absent"),
	strings.Fields("kind schema name subname owner acl_default acl_empty"),
	strings.Fields("kind schema name subname grantor is_public grantee privilege grantable"),
	strings.Fields("schema name role privilege allowed grantable"),
	strings.Fields("schema name column role privilege allowed grantable"),
	strings.Fields("kind schema name role privilege allowed grantable"),
	strings.Fields("creator is_global schema class acl_default acl_length"),
	strings.Fields("creator is_global schema class grantor is_public grantee privilege grantable"),
	{"forbidden"},
}
var privilegeCaps = []int{44, 352, 2, 219, 344, 576, 2496, 212, 4, 4, 0}
var privilegeRoles = strings.Fields("aervium_runtime aervium_migrator aervium_storage_owner aervium_bookkeeping_executor")
var privilegeTableNames = strings.Fields("SELECT INSERT DELETE UPDATE TRUNCATE REFERENCES TRIGGER MAINTAIN")
var privilegeColumnNames = strings.Fields("SELECT INSERT UPDATE REFERENCES")

// Metadata is consumed by the existing fixed framing whitelist, not a dynamic
// query facility. Bounds are engineering ceilings, not native profile evidence.
func privilegeQuerySpecs() []sourceQuery {
	sqls := []string{privilegeTypesSQL, privilegeTypeFunctionsSQL, privilegeCollationsSQL, privilegeObjectsSQL, privilegeEntriesSQL, privilegeTablesSQL, privilegeColumnsSQL, privilegeRightsSQL, privilegeDefaultsSQL, privilegeDefaultEntriesSQL, privilegeOutsideSQL}
	out := make([]sourceQuery, len(sqls))
	for i, sql := range sqls {
		types := make([]byte, len(privilegeColumns[i]))
		widths := make([]int, len(types))
		for j, n := range privilegeColumns[i] {
			types[j] = 's'
			switch n {
			case "preferred", "defined", "by_value", "not_null", "base_absent", "relation_absent", "element_absent", "array_absent", "collation_absent", "default_absent", "parsed_default_absent", "acl_default", "acl_empty", "absent", "arguments_resolved", "security_definer", "deterministic", "collcollate_absent", "collctype_absent", "colllocale_absent", "collicurules_absent", "collversion_absent", "actual_version_absent", "is_public", "grantable", "allowed", "is_global", "forbidden":
				types[j] = 'b'
			case "length", "type_modifier", "dimensions", "encoding", "acl_length", "input_count":
				types[j] = 'i'
			}
			if strings.HasSuffix(n, "_hex") {
				widths[j] = 8192
			}
			if n == "arguments_hex" || n == "arguments" {
				widths[j] = 2048
			}
		}
		out[i] = sourceQuery{sql: sql, columns: privilegeColumns[i], types: string(types), widths: widths, rows: privilegeCaps[i] + 1}
	}
	return out
}

// Uses the ORIGINAL caller context and Session. Each Rows is joined/closed on
// every path by relationRead. Only the outer collector owns Session.Close.
func collectPrivilegeRecords(ctx context.Context, s Session) (map[string][]map[string]any, error) {
	if s == nil || !live(ctx) {
		return nil, ErrQuery
	}
	out := make(map[string][]map[string]any, len(privilegeFamilies))
	for i, spec := range privilegeQuerySpecs() {
		rows, e := relationRead(ctx, s, spec.sql, spec.columns, privilegeCaps[i])
		if e != nil {
			return nil, e
		}
		out[privilegeFamilies[i]] = rows
	}
	if !privilegeRecordsValid(out) || !live(ctx) {
		return nil, ErrObservation
	}
	for _, rows := range out {
		sort.Slice(rows, func(i, j int) bool { return privilegeRecordKey(rows[i]) < privilegeRecordKey(rows[j]) })
	}
	return out, nil
}

func privilegeRecordKey(r map[string]any) string {
	var b strings.Builder
	for _, k := range []string{"kind", "schema", "name", "subname", "column", "use", "role", "creator", "class", "grantor", "grantee", "privilege"} {
		if s, ok := r[k].(string); ok {
			b.WriteString(s)
		}
		b.WriteByte(0)
	}
	if flag(r["is_public"], true) {
		b.WriteByte(1)
	}
	return b.String()
}
func privilegeFields(r map[string]any, index int) bool {
	return relationFields(r, privilegeColumns[index], false)
}
func privilegeIn(s string, values []string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}
func privilegeString(r map[string]any, k string) string { s, _ := r[k].(string); return s }
func privilegeAbsent(r map[string]any, flagName string, names ...string) bool {
	absent, ok := r[flagName].(bool)
	if !ok {
		return false
	}
	for _, n := range names {
		v := r[n]
		if absent {
			if v != nil {
				return false
			}
		} else if s, ok := v.(string); !ok || s == "" || len(s) > 63 {
			return false
		}
	}
	return true
}
func privilegeHexPair(r map[string]any, stem string) bool {
	absent, ok := r[stem+"_absent"].(bool)
	if !ok {
		return false
	}
	v := r[stem+"_hex"]
	if absent {
		return v == nil
	}
	s, ok := v.(string)
	if !ok || len(s) > 8192 || len(s)%2 != 0 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && hex.EncodeToString(b) == s && utf8.Valid(b) && !strings.ContainsRune(string(b), 0)
}

// Complete source shapes and exact effective matrix are checked independently
// of byte equality. Generated ABI/locale/function bytes still require the
// separately reviewed native profile; an observed descriptor cannot adopt them.
func privilegeRecordsValid(all map[string][]map[string]any) bool {
	if len(all) != len(privilegeFamilies) {
		return false
	}
	for i, f := range privilegeFamilies {
		rows, ok := all[f]
		if !ok || len(rows) > privilegeCaps[i] {
			return false
		}
		seen := map[string]bool{}
		for _, r := range rows {
			if !privilegeFields(r, i) {
				return false
			}
			k := privilegeRecordKey(r)
			if seen[k] {
				return false
			}
			seen[k] = true
		}
	}
	if len(all["types"]) != 44 || len(all["type_functions"]) != 352 || len(all["collations"]) != 2 || len(all["acl_objects"]) != 219 || len(all["table_rights"]) != 576 || len(all["column_rights"]) != 2496 || len(all["object_rights"]) != 212 || len(all["defaults"]) != 4 || len(all["default_entries"]) != 4 || len(all["outside_grants"]) != 0 {
		return false
	}
	types := map[string]bool{}
	for _, r := range all["types"] {
		if !privilegeTypeValid(r) {
			return false
		}
		types[privilegeString(r, "kind")+"/"+privilegeString(r, "name")] = true
	}
	for _, r := range all["type_functions"] {
		if !types[privilegeString(r, "kind")+"/"+privilegeString(r, "name")] || !privilegeTypeFunctionValid(r) {
			return false
		}
	}
	for _, r := range all["collations"] {
		if !privilegeCollationValid(r) {
			return false
		}
	}
	objects := privilegeExpectedObjects()
	if len(objects) != 219 {
		return false
	}
	for _, r := range all["acl_objects"] {
		if !privilegeObjectValid(r, objects) {
			return false
		}
	}
	expected := privilegeExpectedEntries(objects)
	if len(all["acl_entries"]) != len(expected) {
		return false
	}
	for _, r := range all["acl_entries"] {
		if !privilegeEntryValid(r, expected) {
			return false
		}
	}
	for _, r := range all["table_rights"] {
		if !privilegeEffectiveValid(r, false) {
			return false
		}
	}
	for _, r := range all["column_rights"] {
		if !privilegeEffectiveValid(r, true) {
			return false
		}
	}
	for _, r := range all["object_rights"] {
		if !privilegeObjectRightValid(r) {
			return false
		}
	}
	for _, r := range all["defaults"] {
		if !privilegeDefaultValid(r, false) {
			return false
		}
	}
	for _, r := range all["default_entries"] {
		if !privilegeDefaultValid(r, true) {
			return false
		}
	}
	return true
}
