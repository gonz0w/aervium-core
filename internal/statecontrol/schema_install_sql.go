// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	_ "embed"
	"strconv"
	"strings"
)

// Exact CREATE bodies/creator ordering/grants derive from the admitted schema
// fixture, excluding its psql, role creation and transaction-control commands.
// The22 declaration hashes still match schema-source-inventory-v1.json, whose
// fixed SHA256 is3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8.
// This compiled plan supplies no native catalog expectation or execution grant.
//
//go:embed schema_install.sql
var schemaInstallSQL string

const schemaInstallBegin = "BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE"
const schemaInstallStepCount = 150

type schemaInstallStep struct{ sql, tag string }

func schemaDatabaseName(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, b := range []byte(s[1:]) {
		if b != '_' && (b < 'a' || b > 'z') && (b < '0' || b > '9') {
			return false
		}
	}
	return true
}
func schemaInstallPlan(database string) ([]schemaInstallStep, bool) {
	if !schemaDatabaseName(database) {
		return nil, false
	}
	parts := strings.Split(schemaInstallSQL, "\n-- schema-step: ")
	if len(parts) != schemaInstallStepCount+1 {
		return nil, false
	}
	steps := make([]schemaInstallStep, 0, schemaInstallStepCount)
	for _, part := range parts[1:] {
		tag, sql, ok := strings.Cut(part, "\n")
		if !ok {
			return nil, false
		}
		switch tag {
		case "CREATE SCHEMA", "CREATE TABLE", "CREATE INDEX", "CREATE FUNCTION", "GRANT", "REVOKE", "ALTER DEFAULT PRIVILEGES", "SET", "RESET", "INSERT 0 1":
		default:
			return nil, false
		}
		sql = strings.TrimSpace(sql)
		if len(sql) == 0 || len(sql) > 16384 {
			return nil, false
		}
		steps = append(steps, schemaInstallStep{strings.ReplaceAll(sql, "{{database}}", database), tag})
	}
	return steps, true
}

var qSchemaTarget = querySpec{`SELECT (d.datname::pg_catalog.text=$1::pg_catalog.text) AS selected_database,(o.rolname='postgres') AS administrator_owner,(a.rolsuper AND a.rolcanlogin) AS administrator,(d.datallowconn AND NOT d.datistemplate AND pg_catalog.current_setting('server_version_num')='180006' AND pg_catalog.current_setting('search_path')='pg_catalog') AS usable FROM pg_catalog.pg_database d LEFT JOIN pg_catalog.pg_roles o ON o.oid=d.datdba LEFT JOIN pg_catalog.pg_roles a ON a.rolname=session_user WHERE d.datname=pg_catalog.current_database() LIMIT 2`, []column{{"selected_database", 16, 1}, {"administrator_owner", 16, 1}, {"administrator", 16, 1}, {"usable", 16, 1}}, 2}
var qSchemaRoles = querySpec{`SELECT CASE WHEN r.rolname::pg_catalog.text IN ('aervium_bookkeeping_executor','aervium_migrator','aervium_runtime','aervium_storage_owner') THEN r.rolname::pg_catalog.text ELSE NULL END AS name,r.rolsuper AS superuser,r.rolinherit AS inherit,r.rolcreaterole AS create_role,r.rolcreatedb AS create_database,r.rolcanlogin AS login,r.rolreplication AS replication,r.rolbypassrls AS bypass_rls,r.rolconnlimit::pg_catalog.int8 AS connection_limit,(r.rolvaliduntil IS NULL) AS valid_until_absent,(r.rolconfig IS NULL) AS configuration_absent FROM pg_catalog.pg_roles r WHERE pg_catalog.left(r.rolname::pg_catalog.text,8)='aervium_' LIMIT 5`, []column{{"name", 25, 63}, {"superuser", 16, 1}, {"inherit", 16, 1}, {"create_role", 16, 1}, {"create_database", 16, 1}, {"login", 16, 1}, {"replication", 16, 1}, {"bypass_rls", 16, 1}, {"connection_limit", 20, 20}, {"valid_until_absent", 16, 1}, {"configuration_absent", 16, 1}}, 5}
var qSchemaMembership = querySpec{`SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid OR r.oid=m.member WHERE r.rolname IN ('aervium_bookkeeping_executor','aervium_migrator','aervium_runtime','aervium_storage_owner')) AS forbidden`, []column{{"forbidden", 16, 1}}, 1}

// Unknown public/application objects are refused, never dropped or repaired.
// Ownership/grants in OTHER databases are included; local OID coincidence cannot
// turn a foreign object into an allowed current-database default or CONNECT.
var qSchemaScope = querySpec{`WITH protected AS (SELECT oid FROM pg_catalog.pg_roles WHERE rolname IN ('aervium_bookkeeping_executor','aervium_migrator','aervium_runtime','aervium_storage_owner')), target AS (SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()), user_namespaces AS (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','pg_toast')) SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE pg_catalog.left(nspname::pg_catalog.text,8)='aervium_') AS reserved, (EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','pg_toast','public') AND nspname !~ '^pg_(toast_)?temp_[0-9]+$') OR EXISTS(SELECT 1 FROM pg_catalog.pg_class WHERE relnamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE pronamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_type WHERE typnamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_operator WHERE oprnamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_opclass WHERE opcnamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_opfamily WHERE opfnamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_collation WHERE collnamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_conversion WHERE connamespace IN (SELECT oid FROM user_namespaces)) OR EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname<>'plpgsql') OR EXISTS(SELECT 1 FROM pg_catalog.pg_event_trigger) OR EXISTS(SELECT 1 FROM pg_catalog.pg_language WHERE lanname NOT IN ('internal','c','sql','plpgsql'))) AS user_objects, EXISTS(SELECT 1 FROM pg_catalog.pg_shdepend d WHERE d.refclassid='pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid IN (SELECT oid FROM protected) AND d.deptype IN ('o','a','i','r') AND NOT ((d.dbid=(SELECT oid FROM target) AND d.classid='pg_catalog.pg_default_acl'::pg_catalog.regclass AND d.objsubid=0 AND EXISTS(SELECT 1 FROM pg_catalog.pg_default_acl a WHERE a.oid=d.objid AND a.defaclrole IN (SELECT oid FROM protected))) OR (d.dbid=0 AND d.classid='pg_catalog.pg_database'::pg_catalog.regclass AND d.objid=(SELECT oid FROM target) AND d.objsubid=0 AND d.deptype='a'))) AS outside_authority`, []column{{"reserved", 16, 1}, {"user_objects", 16, 1}, {"outside_authority", 16, 1}}, 1}

// Only absent creator defaults or a subset of the four exact safe final global
// owner-only function/type defaults is admitted. Unexpected per-schema, role,
// PUBLIC, login or grant-option defaults refuse BEFORE the first ALTER/CREATE.
var qSchemaDefaults = querySpec{`SELECT o.rolname::pg_catalog.text AS creator,d.defaclobjtype::pg_catalog.text AS class,(d.defaclnamespace=0) AS global,COALESCE(pg_catalog.cardinality(d.defaclacl)=1 AND EXISTS(SELECT 1 FROM pg_catalog.aclexplode(d.defaclacl) a WHERE a.grantor=d.defaclrole AND a.grantee=d.defaclrole AND NOT a.is_grantable AND a.privilege_type=CASE WHEN d.defaclobjtype='f' THEN 'EXECUTE' WHEN d.defaclobjtype='T' THEN 'USAGE' ELSE '' END),false) AS private FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_roles o ON o.oid=d.defaclrole LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace WHERE o.rolname IN ('aervium_bookkeeping_executor','aervium_migrator','aervium_runtime','aervium_storage_owner') OR pg_catalog.left(n.nspname::pg_catalog.text,8)='aervium_' OR EXISTS(SELECT 1 FROM pg_catalog.aclexplode(d.defaclacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee OR r.oid=a.grantor WHERE r.rolname IN ('aervium_bookkeeping_executor','aervium_migrator','aervium_runtime','aervium_storage_owner')) LIMIT 5`, []column{{"creator", 25, 63}, {"class", 25, 1}, {"global", 16, 1}, {"private", 16, 1}}, 5}
var qSchemaDatabaseGrants = querySpec{`SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_database d CROSS JOIN LATERAL pg_catalog.aclexplode(d.datacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee OR r.oid=a.grantor WHERE d.datname=pg_catalog.current_database() AND r.rolname IN ('aervium_bookkeeping_executor','aervium_migrator','aervium_runtime','aervium_storage_owner') AND NOT (a.grantee IN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname IN ('aervium_runtime','aervium_migrator')) AND a.grantor=d.datdba AND a.privilege_type='CONNECT' AND NOT a.is_grantable)) AS forbidden`, []column{{"forbidden", 16, 1}}, 1}

var qSchemaSession = querySpec{qSession.sql + " /* fixed schema final administrator */", qSession.columns, qSession.max}

func schemaInstallQueries() []querySpec {
	return []querySpec{qSchemaTarget, qSchemaRoles, qSchemaMembership, qSchemaScope, qSchemaDefaults, qSchemaDatabaseGrants}
}
func schemaInstallPreflight(c *Control, database string) error {
	for i, q := range schemaInstallQueries() {
		if c.refreshTimeouts(c.ctx) != nil {
			return ErrRejected
		}
		var args []any
		if i == 0 {
			args = []any{database}
		}
		rows, e := c.read(c.ctx, q, 'T', args...)
		if e != nil {
			return ErrRejected
		}
		switch i {
		case 0:
			if len(rows) != 1 {
				return ErrRejected
			}
			for _, v := range rows[0] {
				if string(v) != "t" {
					return ErrRejected
				}
			}
		case 1:
			if !schemaInstallRoles(rows) {
				return ErrRejected
			}
		case 4:
			seen := map[string]bool{}
			for _, row := range rows {
				creator, class := string(row[0]), string(row[1])
				key := creator + ":" + class
				if (creator != "aervium_storage_owner" && creator != "aervium_bookkeeping_executor") || (class != "f" && class != "T") || seen[key] || string(row[2]) != "t" || string(row[3]) != "t" {
					return ErrRejected
				}
				seen[key] = true
			}
		default:
			if len(rows) != 1 {
				return ErrRejected
			}
			for _, v := range rows[0] {
				if string(v) != "f" {
					return ErrRejected
				}
			}
		}
	}
	return nil
}
func schemaInstallRoles(rows [][][]byte) bool {
	if len(rows) != 4 {
		return false
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if len(row) != 11 {
			return false
		}
		name := string(row[0])
		login := "f"
		switch name {
		case "aervium_runtime", "aervium_migrator":
			login = "t"
		case "aervium_storage_owner", "aervium_bookkeeping_executor":
		default:
			return false
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		for _, i := range []int{1, 2, 3, 4, 6, 7} {
			if string(row[i]) != "f" {
				return false
			}
		}
		if string(row[5]) != login || string(row[8]) != "-1" || string(row[9]) != "t" || string(row[10]) != "t" {
			return false
		}
	}
	return true
}

// SchemaInstallProjection is copied fixed pre-decode metadata, not SQL or
// installation permission. Only four checked selected-database spellings are
// variable; no supplied schema/role/expression/statement is accepted.
func SchemaInstallProjection(sql string) (Projection, bool) {
	queries := append(schemaInstallQueries(), qSchemaSession)
	for i, q := range queries {
		if sql != q.sql {
			continue
		}
		p := Projection{ID: "schema-preflight-" + strconv.Itoa(i), MaxRows: q.max, CommandTag: "SELECT", TxStatuses: "T"}
		for _, c := range q.columns {
			p.Columns = append(p.Columns, ProjectionColumn{Name: c.name, OID: c.oid, MaxBytes: c.width})
		}
		return p, true
	}
	if sql == schemaInstallBegin {
		return Projection{ID: "schema-begin", CommandTag: "BEGIN", TxStatuses: "T"}, true
	}
	steps, ok := schemaInstallPlan("a")
	if !ok {
		return Projection{}, false
	}
	for i, s := range steps {
		match := sql == s.sql
		if strings.Contains(s.sql, `DATABASE "a"`) {
			prefix, suffix, found := strings.Cut(s.sql, `"a"`)
			if found && len(sql) >= len(prefix)+len(suffix)+3 && strings.HasPrefix(sql, prefix+`"`) && strings.HasSuffix(sql, `"`+suffix) {
				v := sql[len(prefix)+1 : len(sql)-len(suffix)-1]
				match = schemaDatabaseName(v) && sql == prefix+`"`+v+`"`+suffix
			}
		}
		if match {
			return Projection{ID: "schema-step-" + strconv.Itoa(i), CommandTag: s.tag, TxStatuses: "T"}, true
		}
	}
	return Projection{}, false
}
