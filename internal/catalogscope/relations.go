// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	_ "embed"
	"sort"
	"strings"
)

// Exact PG18.6 pg_class/pg_attribute fields; see catalog-relations-source-v1.md.
// No source is evaluated as SQL and no attmissingval payload is returned.
//
//go:embed queries/c00.sql
var relationMetadataSQL string

//go:embed queries/c01.sql
var relationColumnsSQL string

const relationColumnCount = 156

var relationMetadataColumns = strings.Fields("schema name owner kind persistence access_method column_count check_count has_index has_rules has_triggers has_subclass row_security force_row_security is_shared is_partition replica_identity no_typed_table no_rewrite no_partition_bound no_options default_tablespace acl_default acl_empty row_type_linked array_type_linked toast_present toast_linked")
var relationAttributeColumns = strings.Fields("schema relation ordinal name type_schema type type_modifier dimensions not_null dropped is_local inheritance_count has_default has_missing no_missing_payload no_identity no_generated storage default_compression no_options no_fdw_options collation_absent collation_schema collation acl_default acl_empty")

type relationColumnExpected struct {
	name, typ, collation string
	notNull              bool
}

func relationExpectedColumns(table string) []relationColumnExpected {
	parts := strings.Fields(relationColumnSource[table])
	out := make([]relationColumnExpected, 0, len(parts))
	for _, part := range parts {
		p := strings.Split(part, ":")
		if len(p) != 3 || len(p[1]) < 2 {
			return nil
		}
		out = append(out, relationColumnExpected{name: p[0], typ: p[1][:len(p[1])-1], notNull: p[1][len(p[1])-1] == '!', collation: p[2]})
	}
	return out
}

// collectRelationRecords adds two fixed queries to the ORIGINAL outer attempt.
// It closes every returned result, but never Session: outer CollectProjection
// owns that cleanup and may emit nothing until all original work has joined.
func collectRelationRecords(ctx context.Context, s Session) ([]map[string]any, error) {
	metadata, e := relationRead(ctx, s, relationMetadataSQL, relationMetadataColumns, 18)
	if e != nil {
		return nil, e
	}
	if len(metadata) != 18 {
		return nil, ErrObservation
	}
	byName := make(map[string]map[string]any, 18)
	for _, record := range metadata {
		if !relationMetadataValid(record) {
			return nil, ErrObservation
		}
		n := record["name"].(string)
		if byName[n] != nil {
			return nil, ErrObservation
		}
		byName[n] = record
	}
	attributes, e := relationRead(ctx, s, relationColumnsSQL, relationAttributeColumns, relationColumnCount)
	if e != nil {
		return nil, e
	}
	if len(attributes) != relationColumnCount {
		return nil, ErrObservation
	}
	grouped := make(map[string]map[int64]map[string]any, 18)
	for _, record := range attributes {
		table, _ := record["relation"].(string)
		ordinal, ok := record["ordinal"].(int64)
		expected := relationExpectedColumns(table)
		if !ok || ordinal < 1 || ordinal > int64(len(expected)) || byName[table] == nil || !relationAttributeValid(record, expected[ordinal-1]) {
			return nil, ErrObservation
		}
		if grouped[table] == nil {
			grouped[table] = make(map[int64]map[string]any, len(expected))
		}
		if grouped[table][ordinal] != nil {
			return nil, ErrObservation
		}
		grouped[table][ordinal] = record
	}
	for table, record := range byName {
		expected := relationExpectedColumns(table)
		if len(grouped[table]) != len(expected) {
			return nil, ErrObservation
		}
		ordered := make([]any, len(expected))
		for i := range expected {
			ordered[i] = grouped[table][int64(i)+1]
		}
		record["columns"] = ordered
		if !relationRecordValid(record) {
			return nil, ErrObservation
		}
	}
	sort.Slice(metadata, func(i, j int) bool { return metadata[i]["name"].(string) < metadata[j]["name"].(string) })
	if !live(ctx) {
		return nil, ErrQuery
	}
	return metadata, nil
}

func relationRead(ctx context.Context, s Session, sql string, names []string, cap int) (records []map[string]any, err error) {
	if !live(ctx) || s == nil {
		return nil, ErrQuery
	}
	rows, e := s.Query(ctx, sql)
	if rows != nil {
		defer func() {
			before := rows.Err()
			if rows.Close() != nil {
				err = ErrCleanup
			} else if err != ErrCleanup && (before != nil || rows.Err() != nil || !live(ctx)) {
				err = ErrQuery
			}
			if err != nil {
				records = nil
			}
		}()
	}
	if e != nil || rows == nil || !live(ctx) {
		return nil, ErrQuery
	}
	observed, e := rows.Columns()
	if e != nil || !equalStrings(observed, names) || !live(ctx) {
		return nil, ErrObservation
	}
	for rows.Next() {
		if !live(ctx) || len(records) >= cap {
			return nil, ErrObservation
		}
		cells := make([]any, len(names))
		dest := make([]any, len(names))
		for i := range dest {
			dest[i] = &cells[i]
		}
		if rows.Scan(dest...) != nil || !live(ctx) {
			return nil, ErrQuery
		}
		record := make(map[string]any, len(names))
		for i, n := range names {
			record[n] = cells[i]
		}
		records = append(records, record)
	}
	if !live(ctx) {
		return nil, ErrQuery
	}
	return records, nil
}

func relationFields(record map[string]any, names []string, extra bool) bool {
	want := len(names)
	if extra {
		want++
	}
	if len(record) != want {
		return false
	}
	for _, n := range names {
		if _, ok := record[n]; !ok {
			return false
		}
	}
	if extra {
		_, ok := record["columns"]
		return ok
	}
	return true
}

func relationMetadataValid(r map[string]any) bool {
	if !relationFields(r, relationMetadataColumns, false) {
		return false
	}
	n, _ := r["name"].(string)
	count, ok := r["column_count"].(int64)
	checks, checksOK := r["check_count"].(int64)
	if tables[n] == "" || !text(r["schema"], tables[n]) || !text(r["owner"], "aervium_storage_owner") || !text(r["kind"], "r") || !text(r["persistence"], "p") || !text(r["access_method"], "heap") || !ok || count != int64(len(relationExpectedColumns(n))) || !checksOK || checks < 0 || checks > 32767 || !aclShape(r) {
		return false
	}
	for _, field := range []string{"has_index", "no_typed_table", "no_rewrite", "no_partition_bound", "no_options", "default_tablespace", "row_type_linked", "array_type_linked"} {
		if !flag(r[field], true) {
			return false
		}
	}
	for _, field := range []string{"has_rules", "has_subclass", "row_security", "force_row_security", "is_shared", "is_partition"} {
		if !flag(r[field], false) {
			return false
		}
	}
	if _, ok := r["has_triggers"].(bool); !ok {
		return false
	}
	if !text(r["replica_identity"], "d") {
		return false
	}
	if flag(r["toast_present"], true) {
		return flag(r["toast_linked"], true)
	}
	return flag(r["toast_present"], false) && r["toast_linked"] == nil
}

func relationAttributeValid(r map[string]any, expected relationColumnExpected) bool {
	if !relationFields(r, relationAttributeColumns, false) {
		return false
	}
	table, _ := r["relation"].(string)
	if tables[table] == "" || !text(r["schema"], tables[table]) || !text(r["name"], expected.name) || !text(r["type_schema"], "pg_catalog") || !text(r["type"], expected.typ) || !flag(r["not_null"], expected.notNull) || !aclShape(r) {
		return false
	}
	for _, field := range []string{"type_modifier", "dimensions", "inheritance_count"} {
		want := int64(0)
		if field == "type_modifier" {
			want = -1
		}
		n, ok := r[field].(int64)
		if !ok || n != want {
			return false
		}
	}
	for _, field := range []string{"dropped", "has_default", "has_missing"} {
		if !flag(r[field], false) {
			return false
		}
	}
	for _, field := range []string{"is_local", "no_missing_payload", "no_identity", "no_generated", "default_compression", "no_options", "no_fdw_options"} {
		if !flag(r[field], true) {
			return false
		}
	}
	storage := "p"
	if expected.typ == "text" || expected.typ == "bytea" {
		storage = "x"
	}
	if !text(r["storage"], storage) {
		return false
	}
	if expected.collation == "-" {
		return flag(r["collation_absent"], true) && r["collation_schema"] == nil && r["collation"] == nil
	}
	return flag(r["collation_absent"], false) && text(r["collation_schema"], "pg_catalog") && text(r["collation"], expected.collation)
}

// relationRecordValid is also used by the outer artifact comparator after its
// strict canonical JSON decoder converts integer cells to int64. It accepts only
// this complete fixed table/ordered-column record; matching names alone fail.
func relationRecordValid(r map[string]any) bool {
	if !relationFields(r, relationMetadataColumns, true) {
		return false
	}
	metadata := make(map[string]any, len(relationMetadataColumns))
	for _, n := range relationMetadataColumns {
		metadata[n] = r[n]
	}
	if !relationMetadataValid(metadata) {
		return false
	}
	n := r["name"].(string)
	expected := relationExpectedColumns(n)
	columns, ok := r["columns"].([]any)
	if !ok || len(columns) != len(expected) {
		return false
	}
	for i, value := range columns {
		column, ok := value.(map[string]any)
		if !ok || !text(column["relation"], n) || !relationAttributeValid(column, expected[i]) {
			return false
		}
		ordinal, ok := column["ordinal"].(int64)
		if !ok || ordinal != int64(i)+1 {
			return false
		}
	}
	return true
}
