// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

const fullProfile = "pg18.6-complete-catalog-source-v1"

// Candidate collection bounds only. They cannot replace native profile review.
var fullLimits = catalogbytes.Limits{Bytes: 4 * 1024 * 1024, Depth: 9, Nodes: 524288, Container: 8192, String: 131072}

var fullRoleNames = []string{"aervium_bookkeeping_executor", "aervium_migrator", "aervium_runtime", "aervium_storage_owner"}
var privilegeTypeFamilies = []string{"types", "type_functions", "collations"}
var privilegeOtherFamilies = []string{"acl_objects", "acl_entries", "table_rights", "column_rights", "object_rights", "defaults", "default_entries", "outside_grants"}

// CollectFull owns a disposable prepared session and always closes that original
// session before publishing its artifact. It never dials/launches or admits use.
func CollectFull(ctx context.Context, peer string, session Session) (result Result, err error) {
	if session == nil {
		return Result{}, ErrObservation
	}
	if ctx == nil || (peer != "aervium_runtime" && peer != "aervium_migrator") {
		if session.Close() != nil {
			return Result{}, ErrCleanup
		}
		return Result{}, ErrObservation
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	defer func() {
		if session.Close() != nil {
			err = ErrCleanup
		}
		if err == nil && !live(work) {
			err = ErrQuery
		}
		if err != nil {
			result = Result{}
		}
	}()
	return observeFull(work, peer, session, false)
}

// ObserveInstalled borrows the original already prepared/locked session. It
// NEVER closes or releases it: the private installed owner must compare, perform
// fresh pre-use checks, retain it through protected use and positively finish it.
// Its result is detached metadata, never an admission token. The backend binds
// installedContextSQL's sole parameter to its original fixed target plan.
func ObserveInstalled(ctx context.Context, peer string, session Session) (Result, error) {
	if !live(ctx) || session == nil || (peer != "postgres" && peer != "aervium_runtime" && peer != "aervium_migrator") {
		return Result{}, ErrObservation
	}
	d, _ := ctx.Deadline()
	if time.Until(d) > 5*time.Second {
		return Result{}, ErrObservation
	}
	return observeFull(ctx, peer, session, true)
}

func observeFull(ctx context.Context, peer string, s Session, installed bool) (Result, error) {
	var scope [5][]map[string]any
	for i := range columns {
		var records []map[string]any
		var err error
		if i == 0 && installed {
			records, err = relationRead(ctx, s, installedContextSQL, columns[0], 1)
			if err == nil && (len(records) != 1 || !recordValid(0, records[0], peer)) {
				err = ErrObservation
			}
		} else {
			records, err = collectQuery(ctx, s, i, peer)
		}
		if err != nil {
			return Result{}, err
		}
		captureScopeFamily(&scope, i, records)
	}
	discovery, e := encode(scope)
	if e != nil {
		return Result{}, e
	}
	functions, e := collectFunctionRecords(ctx, s)
	if e != nil {
		return Result{}, e
	}
	relations, e := collectRelationRecords(ctx, s)
	if e != nil {
		return Result{}, e
	}
	roles, e := collectFullRoles(ctx, s)
	if e != nil {
		return Result{}, e
	}
	structure, e := collectStructureRecords(ctx, s)
	if e != nil {
		return Result{}, e
	}
	privileges, e := collectPrivilegeRecords(ctx, s)
	if e != nil {
		return Result{}, e
	}
	if !live(ctx) {
		return Result{}, ErrQuery
	}
	r, e := encodeFull(discovery.Bytes, functions, relations, roles, structure, privileges)
	if e != nil {
		return Result{}, e
	}
	if !live(ctx) {
		return Result{}, ErrQuery
	}
	return r, nil
}

func collectFullRoles(ctx context.Context, s Session) ([]map[string]any, error) {
	queries := fullQuerySpecs(false)[12:15]
	roles, e := relationRead(ctx, s, queries[0].sql, queries[0].columns, 4)
	if e != nil {
		return nil, e
	}
	if !fullRolesValid(roles) {
		return nil, ErrObservation
	}
	for _, q := range queries[1:] {
		records, e := relationRead(ctx, s, q.sql, q.columns, 0)
		if e != nil {
			return nil, e
		}
		if len(records) != 0 {
			return nil, ErrObservation
		}
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i]["name"].(string) < roles[j]["name"].(string) })
	return roles, nil
}
func fullRolesValid(roles []map[string]any) bool {
	if len(roles) != 4 {
		return false
	}
	seen := map[string]bool{}
	for _, r := range roles {
		n, _ := r["name"].(string)
		known := false
		for _, v := range fullRoleNames {
			known = known || n == v
		}
		if !known || seen[n] || len(r) != 11 {
			return false
		}
		seen[n] = true
		for _, k := range []string{"superuser", "inherit", "create_role", "create_database", "replication", "bypass_rls"} {
			if !flag(r[k], false) {
				return false
			}
		}
		if !flag(r["login"], n == "aervium_runtime" || n == "aervium_migrator") || !functionInt(r, "connection_limit", -1) || !flag(r["valid_until_absent"], true) || !flag(r["configuration_absent"], true) {
			return false
		}
	}
	return true
}

func recordsValue(records []map[string]any) []any {
	out := make([]any, len(records))
	for i, r := range records {
		out[i] = r
	}
	return out
}
func familyValue(records map[string][]map[string]any, names []string) map[string]any {
	out := map[string]any{}
	for _, n := range names {
		out[n] = recordsValue(records[n])
	}
	return out
}
func relationColumnValues(relations []map[string]any) []any {
	out := []any{}
	for _, r := range relations {
		out = append(out, r["columns"].([]any)...)
	}
	return out
}

func decodeSourceValue(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value any
	if d.Decode(&value) != nil {
		return nil, ErrObservation
	}
	return projectionNumbers(value)
}

func encodeFull(scope []byte, functions, relations, roles []map[string]any, structure, privileges map[string][]map[string]any) (Result, error) {
	if _, e := encodeProjection(scope, functions, relations); e != nil {
		return Result{}, ErrObservation
	}
	if !fullRolesValid(roles) || !structureRecordsValid(structure) || !privilegeRecordsValid(privileges) {
		return Result{}, ErrObservation
	}
	if !fullCrossLinks(relations, functions, structure, privileges) {
		return Result{}, ErrObservation
	}
	for family, records := range structure {
		sort.Slice(records, func(i, j int) bool { return structureKey(family, records[i]) < structureKey(family, records[j]) })
	}
	for _, records := range privileges {
		sort.Slice(records, func(i, j int) bool { return privilegeRecordKey(records[i]) < privilegeRecordKey(records[j]) })
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i]["name"].(string) < roles[j]["name"].(string) })
	scopeValue, e := decodeSourceValue(scope)
	if e != nil {
		return Result{}, e
	}
	families := map[string]any{
		"schemas_database": scopeValue, "relations": recordsValue(relations), "columns": relationColumnValues(relations),
		"constraints": recordsValue(structure["constraints"]), "indexes": recordsValue(structure["indexes"]), "functions": recordsValue(functions),
		"types_collations":              familyValue(privileges, privilegeTypeFamilies),
		"triggers_dependencies_denials": familyValue(structure, []string{"generated", "triggers", "dependencies", "denials"}),
		"roles_membership":              map[string]any{"roles": recordsValue(roles), "memberships": []any{}, "settings": []any{}},
		"acl_defaults_effective_rights": familyValue(privileges, privilegeOtherFamilies),
	}
	b, e := catalogbytes.Encode(map[string]any{"profile": fullProfile, "projection_contract": int64(1), "families": families}, fullLimits)
	if e != nil {
		return Result{}, ErrObservation
	}
	h, e := catalogbytes.Digest(b, fullLimits)
	if e != nil {
		return Result{}, ErrObservation
	}
	return Result{Bytes: b, SHA256: h}, nil
}

// Independent families cannot disagree while still passing their own shapes.
// Count/flag consistency alone is not a substitute for every exact record.
func fullCrossLinks(relations, functions []map[string]any, structure, privileges map[string][]map[string]any) bool {
	checks, triggers, indexes := map[string]int64{}, map[string]int64{}, map[string]int64{}
	generated := map[string]map[string]any{}
	for _, r := range structure["constraints"] {
		if text(r["kind"], "c") {
			checks[stringCell(r, "relation")]++
		}
	}
	for _, r := range structure["triggers"] {
		triggers[stringCell(r, "relation")]++
	}
	for _, r := range structure["indexes"] {
		indexes[stringCell(r, "relation")]++
	}
	for _, r := range structure["generated"] {
		generated[stringCell(r, "parent")] = r
	}
	acls := map[string]map[string]any{}
	for _, r := range privileges["acl_objects"] {
		acls[privilegeObjectFrom(r)] = r
	}
	sameACL := func(a, b map[string]any) bool {
		return a != nil && b != nil && a["acl_default"] == b["acl_default"] && a["acl_empty"] == b["acl_empty"]
	}
	for _, r := range relations {
		n, schema := stringCell(r, "name"), stringCell(r, "schema")
		qualified := schema + "." + n
		if !functionInt(r, "check_count", checks[qualified]) || !flag(r["has_triggers"], triggers[qualified] > 0) || !flag(r["has_index"], indexes[qualified] > 0) || generated[qualified] == nil || r["toast_present"] != generated[qualified]["present"] || !sameACL(r, acls[privilegeObjectKey("table", schema, n, "")]) {
			return false
		}
		for _, value := range r["columns"].([]any) {
			c := value.(map[string]any)
			if !sameACL(c, acls[privilegeObjectKey("column", schema, n, stringCell(c, "name"))]) {
				return false
			}
		}
	}
	for _, r := range functions {
		if !sameACL(r, acls[privilegeObjectKey("function", "aervium_bookkeeping", stringCell(r, "name"), "")]) {
			return false
		}
	}
	return true
}

func parseRecordValues(value any) ([]map[string]any, error) {
	values, ok := value.([]any)
	if !ok {
		return nil, ErrObservation
	}
	out := make([]map[string]any, len(values))
	for i, v := range values {
		r, ok := v.(map[string]any)
		if !ok {
			return nil, ErrObservation
		}
		out[i] = r
	}
	return out, nil
}
func parseFamilyValues(value any, names []string) (map[string][]map[string]any, error) {
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != len(names) {
		return nil, ErrObservation
	}
	out := map[string][]map[string]any{}
	for _, n := range names {
		r, e := parseRecordValues(obj[n])
		if e != nil {
			return nil, e
		}
		out[n] = r
	}
	return out, nil
}

// ValidateFull checks the complete source grammar/semantics. It is not native
// baseline authority. In particular, a valid observation cannot supply expected
// native records, counts, deparse bytes or source/package provenance for itself.
func ValidateFull(data []byte) error {
	if catalogbytes.Validate(data, fullLimits) != nil {
		return ErrObservation
	}
	v, e := decodeSourceValue(data)
	if e != nil {
		return e
	}
	obj, ok := v.(map[string]any)
	if !ok || len(obj) != 3 || obj["profile"] != fullProfile || obj["projection_contract"] != int64(1) {
		return ErrObservation
	}
	f, ok := obj["families"].(map[string]any)
	if !ok || len(f) != 10 {
		return ErrObservation
	}
	scope, e := catalogbytes.Encode(f["schemas_database"], limits)
	if e != nil {
		return ErrObservation
	}
	functions, e := parseRecordValues(f["functions"])
	if e != nil {
		return e
	}
	relations, e := parseRecordValues(f["relations"])
	if e != nil {
		return e
	}
	rolesObj, ok := f["roles_membership"].(map[string]any)
	if !ok || len(rolesObj) != 3 {
		return ErrObservation
	}
	for _, n := range []string{"memberships", "settings"} {
		a, ok := rolesObj[n].([]any)
		if !ok || len(a) != 0 {
			return ErrObservation
		}
	}
	roles, e := parseRecordValues(rolesObj["roles"])
	if e != nil {
		return e
	}
	structure, e := parseFamilyValues(f["triggers_dependencies_denials"], []string{"generated", "triggers", "dependencies", "denials"})
	if e != nil {
		return e
	}
	for _, n := range []string{"constraints", "indexes"} {
		r, e := parseRecordValues(f[n])
		if e != nil {
			return e
		}
		structure[n] = r
	}
	privileges, e := parseFamilyValues(f["types_collations"], privilegeTypeFamilies)
	if e != nil {
		return e
	}
	other, e := parseFamilyValues(f["acl_defaults_effective_rights"], privilegeOtherFamilies)
	if e != nil {
		return e
	}
	for k, r := range other {
		privileges[k] = r
	}
	r, e := encodeFull(scope, functions, relations, roles, structure, privileges)
	if e != nil || !bytes.Equal(r.Bytes, data) {
		return ErrObservation
	}
	return nil
}

// CompareFull validates BOTH complete descriptors and compares exact bytes.
func CompareFull(expected, observed []byte) error {
	// Unequal bytes can never match. Equal descriptors have identical syntax
	// and semantics, so one complete validation proves both without decoding
	// and re-encoding the same full catalog twice inside the original deadline.
	if !bytes.Equal(expected, observed) || ValidateFull(expected) != nil {
		return ErrObservation
	}
	return nil
}
