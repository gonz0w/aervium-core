// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	_ "embed"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"slices"
	"strings"
	"sync"
)

// ColumnSpec is fixed source framing metadata, not server-supplied authority.
// NULL is preserved at the transport boundary and independently checked by the
// semantic mapper. OIDs here identify wire scalar types only, not catalog objects.
type ColumnSpec struct {
	Name     string
	OID      uint32
	MaxBytes int
	Nullable bool
}

// QuerySpec supplies one immutable SQL/response pair. Returned slices are copies;
// a caller cannot enlarge the compiled allowlist or change another observation.
type QuerySpec struct {
	SQL     string
	Columns []ColumnSpec
	MaxRows int
}

type sourceQuery struct {
	sql     string
	columns []string
	types   string
	widths  []int
	rows    int
}

// Only this installed variant binds the selected name through the original
// child-owned plan's parameter. No fixture database name is a product target.
// Actual socket/cluster/identity custody still belongs to the retained backend.
const installedContextSQL = `SELECT
 CASE WHEN session_user IN ('postgres', 'aervium_runtime', 'aervium_migrator')
   THEN session_user::text ELSE NULL END AS peer,
 (current_user = session_user) AS identity_equal,
 (pg_catalog.current_database()::text = $1::text) AS target_equal,
 (pg_catalog.current_setting('server_version_num') = '180006') AS version_equal,
 (pg_catalog.current_setting('fsync') = 'on' AND
  pg_catalog.current_setting('full_page_writes') = 'on' AND
  pg_catalog.current_setting('synchronous_commit') = 'on') AS flush_equal;`

func selectedQuerySpecs(installed bool) []sourceQuery {
	contextSQL := s00
	if installed {
		contextSQL = installedContextSQL
	}
	queries := []sourceQuery{
		{sql: contextSQL, columns: columns[0], types: "sbbbb", rows: 2},
		{sql: s01, columns: columns[1], types: sourceKinds(columns[1], "connection_limit", "locale_within_limit is_template allow_connections acl_default acl_empty runtime_connect migrator_connect runtime_create_temp migrator_create_temp"), widths: []int{63, 63, 63, 1, 8192, 8192, 8192, 8192, 8192}, rows: 2},
		{sql: s02, columns: columns[2], types: "ssbbbbbbbb", rows: 7},
		{sql: s03, columns: columns[3], types: "sssbssb", rows: 29},
		{sql: s04, columns: columns[4], types: "sssss", rows: 19},
		{sql: s05, columns: columns[5], types: "ssssissssssss", rows: 3},
		{sql: s06, columns: columns[6], types: "b", rows: 1},
	}
	functionTypes := sourceKinds(functionColumns[0], "input_count input_dimensions input_lower input_length all_dimensions all_lower all_length modes_dimensions modes_lower modes_length names_dimensions names_lower names_length default_count config_dimensions config_lower config_length", "security_definer strict leakproof returns_set variadic_absent support_absent transforms_absent defaults_absent parsed_body_absent binary_absent body_within_limit acl_default acl_empty runtime_execute runtime_grant migrator_execute migrator_grant")
	// Construct widths by source field name, never by an observed declaration.
	widths := make([]int, len(functionColumns[0]))
	for i, n := range functionColumns[0] {
		if n == "body_hex" {
			widths[i] = 8192
		}
		if n == "config0" {
			widths[i] = 256
		}
	}
	queries = append(queries,
		sourceQuery{sql: f00, columns: functionColumns[0], types: functionTypes, widths: widths, rows: 3},
		sourceQuery{sql: f01, columns: functionColumns[1], types: "ssissssss", rows: 16},
		sourceQuery{sql: f02, columns: functionColumns[2], types: "sssbssb", rows: 7},
		sourceQuery{sql: relationMetadataSQL, columns: relationMetadataColumns, types: sourceKinds(relationMetadataColumns, "column_count check_count", "has_index has_rules has_triggers has_subclass row_security force_row_security is_shared is_partition no_typed_table no_rewrite no_partition_bound no_options default_tablespace acl_default acl_empty row_type_linked array_type_linked toast_present toast_linked"), rows: 19},
		sourceQuery{sql: relationColumnsSQL, columns: relationAttributeColumns, types: sourceKinds(relationAttributeColumns, "ordinal type_modifier dimensions inheritance_count", "not_null dropped is_local has_default has_missing no_missing_payload no_identity no_generated default_compression no_options no_fdw_options collation_absent acl_default acl_empty"), rows: 157},
	)
	return queries
}

// The legacy R01 int4 wire stays frozen. FULL uses one explicit bigint cast
// so every full integer scalar has the same strict OID20/int64 representation.
//
//go:embed queries/rfull.sql
var fullRolesSQL string

func fullQuerySpecs(installed bool) []sourceQuery {
	queries := selectedQuerySpecs(installed)
	for i, shape := range []struct {
		names []string
		types string
		rows  int
	}{
		{[]string{"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent"}, "sbbbbbbbibb", 5},
		{[]string{"forbidden_membership"}, "b", 1},
		{[]string{"forbidden_setting"}, "b", 1},
	} {
		q, _ := catalogroles.QueryText(i + 1)
		if i == 0 {
			q = fullRolesSQL
		}
		queries = append(queries, sourceQuery{sql: q, columns: shape.names, types: shape.types, rows: shape.rows})
	}
	queries = append(queries, structureQuerySpecs()...)
	return append(queries, privilegeQuerySpecs()...)
}

func (q sourceQuery) spec() (QuerySpec, bool) {
	if q.sql == "" || len(q.columns) < 1 || len(q.columns) > 64 || len(q.types) != len(q.columns) || len(q.widths) > len(q.columns) || q.rows < 1 || q.rows > 4097 {
		return QuerySpec{}, false
	}
	result := QuerySpec{SQL: q.sql, MaxRows: q.rows}
	rowBytes := 2 + 4*len(q.columns)
	seen := map[string]bool{}
	for i, n := range q.columns {
		if !name(n) || seen[n] {
			return QuerySpec{}, false
		}
		seen[n] = true
		c := ColumnSpec{Name: n, Nullable: true}
		switch q.types[i] {
		case 's':
			c.OID, c.MaxBytes = 25, 63
		case 'b':
			c.OID, c.MaxBytes = 16, 1
		case 'i':
			c.OID, c.MaxBytes = 20, 20
		default:
			return QuerySpec{}, false
		}
		if i < len(q.widths) && q.widths[i] > 0 {
			c.MaxBytes = q.widths[i]
		}
		if c.MaxBytes < 1 || c.MaxBytes > 262144 {
			return QuerySpec{}, false
		}
		rowBytes += c.MaxBytes
		result.Columns = append(result.Columns, c)
	}
	if rowBytes > 540672 || int64(rowBytes+5)*int64(q.rows)+16384 > 16*1024*1024 {
		return QuerySpec{}, false
	}
	return result, true
}

// FullQuerySpec exposes only the compiled complete-source sequence. Installed
// mode selects one parameterized context query, never a target/SQL override.
func FullQuerySpec(index int, installed bool) (QuerySpec, bool) {
	queries := compiledQuerySpecs(installed)
	if index < 0 || index >= len(queries) {
		return QuerySpec{}, false
	}
	return detachedQuerySpec(queries[index]), true
}

// Compile only fixed source metadata once. No observed catalog, target, caller
// input or admission result enters this private table. Every exported slice is
// detached so a transport caller cannot alter another query's fixed limits.
var compiledSourceQueries struct {
	once     sync.Once
	profiles [2][]QuerySpec
}

func compiledQuerySpecs(installed bool) []QuerySpec {
	compiledSourceQueries.once.Do(func() {
		var profiles [2][]QuerySpec
		for mode := range profiles {
			for _, source := range fullQuerySpecs(mode == 1) {
				query, ok := source.spec()
				if !ok {
					return
				}
				profiles[mode] = append(profiles[mode], query)
			}
		}
		compiledSourceQueries.profiles = profiles
	})
	if installed {
		return compiledSourceQueries.profiles[1]
	}
	return compiledSourceQueries.profiles[0]
}

func detachedQuerySpec(query QuerySpec) QuerySpec {
	query.Columns = slices.Clone(query.Columns)
	return query
}

// SpecForStatement is the fixed native pre-decode allowlist. Unknown SQL refuses.
func SpecForStatement(sql string) (QuerySpec, bool) {
	for _, installed := range []bool{false, true} {
		for _, q := range compiledQuerySpecs(installed) {
			if sql == q.SQL {
				return detachedQuerySpec(q), true
			}
		}
	}
	return QuerySpec{}, false
}

// Fixed source column names select scalar kinds; this is never fed server names.
func sourceKinds(names []string, integers, booleans string) string {
	kinds := make([]byte, len(names))
	integerFields, booleanFields := strings.Fields(integers), strings.Fields(booleans)
	for i, n := range names {
		kinds[i] = 's'
		for _, v := range integerFields {
			if n == v {
				kinds[i] = 'i'
			}
		}
		for _, v := range booleanFields {
			if n == v {
				kinds[i] = 'b'
			}
		}
	}
	return string(kinds)
}
