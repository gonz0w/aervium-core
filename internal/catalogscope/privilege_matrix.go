// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import "strings"

// Source-known grant matrix, independently separate from catalog observations.
// Names are public schema identifiers, never credential material.
func privilegeUpdates(table, role string) []string {
	if role == "aervium_bookkeeping_executor" {
		switch table {
		case "encryption_attempt":
			return []string{"attempts"}
		case "decision_watermark":
			return []string{"utc_seconds", "nanoseconds"}
		}
		return nil
	}
	switch table {
	case "account_anchor":
		return []string{"singleton"}
	case "account_state":
		if role == "aervium_migrator" {
			return []string{"allocation_floor", "active_wrapping_key_id"}
		}
		return []string{"allocation_floor"}
	case "live_principal":
		return []string{"trust_document", "trust_size", "policy_contract", "binding_contract"}
	case "inline_policy":
		return []string{"document", "semantic_size", "policy_contract"}
	case "live_credential":
		return []string{"status"}
	case "export_state":
		return []string{"last_sequence", "exported_through", "pending_records", "pending_bytes"}
	case "credential_secret", "live_secret":
		if role == "aervium_migrator" {
			return []string{"wrapping_key_id", "envelope"}
		}
	case "active_state":
		if role == "aervium_migrator" {
			return []string{"ca_record_id", "leaf_record_id", "cursor_record_id"}
		}
	}
	return nil
}
func privilegeTableAllowed(table, role, permission string) bool {
	if role == "aervium_storage_owner" {
		return true
	}
	if role == "aervium_bookkeeping_executor" {
		return permission == "SELECT" && (table == "encryption_attempt" || table == "decision_watermark")
	}
	if permission == "SELECT" {
		return true
	}
	if permission == "DELETE" {
		return privilegeIn(table, strings.Fields("live_principal inline_policy trust_binding live_credential credential_secret")) || role == "aervium_migrator" && table == "live_secret"
	}
	if permission != "INSERT" {
		return false
	}
	if privilegeIn(table, strings.Fields("object_lifetime live_principal inline_policy trust_binding live_credential credential_secret audit_event")) {
		return true
	}
	return role == "aervium_migrator" && table != "installation"
}
func privilegeEffectiveValid(r map[string]any, column bool) bool {
	table, role, perm := privilegeString(r, "name"), privilegeString(r, "role"), privilegeString(r, "privilege")
	schema := tables[table]
	if schema == "" || !text(r["schema"], schema) || !privilegeIn(role, privilegeRoles) {
		return false
	}
	list := privilegeTableNames
	if column {
		list = privilegeColumnNames
	}
	if !privilegeIn(perm, list) {
		return false
	}
	allowed := privilegeTableAllowed(table, role, perm)
	if column {
		c := privilegeString(r, "column")
		known := false
		for _, entry := range relationExpectedColumns(table) {
			if entry.name == c {
				known = true
			}
		}
		if !known {
			return false
		}
		allowed = allowed || perm == "UPDATE" && privilegeIn(c, privilegeUpdates(table, role))
	}
	return flag(r["allowed"], allowed) && flag(r["grantable"], role == "aervium_storage_owner")
}

type privilegeObject struct {
	kind, schema, name, subname, owner string
	defaultACL                         bool
}

func privilegeObjectKey(kind, schema, name, subname string) string {
	return kind + "/" + schema + "/" + name + "/" + subname
}
func privilegeObjectFrom(r map[string]any) string {
	return privilegeObjectKey(privilegeString(r, "kind"), privilegeString(r, "schema"), privilegeString(r, "name"), privilegeString(r, "subname"))
}
func privilegeExpectedObjects() map[string]privilegeObject {
	out := map[string]privilegeObject{}
	add := func(kind, schema, n, sub, owner string, def bool) {
		o := privilegeObject{kind, schema, n, sub, owner, def}
		out[privilegeObjectKey(kind, schema, n, sub)] = o
	}
	add("database", "", "target_database", "", "postgres", false)
	for _, schema := range schemas {
		owner := "aervium_storage_owner"
		if schema == "public" {
			owner = "pg_database_owner"
		}
		add("schema", "", schema, "", owner, false)
	}
	for table, schema := range tables {
		for _, kind := range []string{"table", "row", "array"} {
			add(kind, schema, table, "", "aervium_storage_owner", kind == "array")
		}
		for _, col := range relationExpectedColumns(table) {
			explicit := false
			for _, role := range privilegeRoles {
				if role != "aervium_storage_owner" && privilegeIn(col.name, privilegeUpdates(table, role)) {
					explicit = true
				}
			}
			add("column", schema, table, col.name, "aervium_storage_owner", !explicit)
		}
	}
	for _, f := range []string{"reserve_attempt", "advance_time"} {
		add("function", "aervium_bookkeeping", f, "", "aervium_bookkeeping_executor", false)
	}
	return out
}
func privilegeObjectValid(r map[string]any, expected map[string]privilegeObject) bool {
	o, ok := expected[privilegeObjectFrom(r)]
	if !ok || !text(r["owner"], o.owner) || !flag(r["acl_default"], o.defaultACL) {
		return false
	}
	if o.defaultACL {
		return r["acl_empty"] == nil
	}
	return flag(r["acl_empty"], false)
}
func privilegeEntryKey(object, grantor, grantee, permission string) string {
	return object + "/" + grantor + "/" + grantee + "/" + permission
}
func privilegeExpectedEntries(objects map[string]privilegeObject) map[string]bool {
	out := map[string]bool{}
	for k, o := range objects {
		add := func(role, perm string) { out[privilegeEntryKey(k, o.owner, role, perm)] = true }
		switch o.kind {
		case "database":
			for _, perm := range []string{"CONNECT", "CREATE", "TEMPORARY"} {
				add(o.owner, perm)
			}
			add("aervium_runtime", "CONNECT")
			add("aervium_migrator", "CONNECT")
		case "schema":
			add(o.owner, "USAGE")
			add(o.owner, "CREATE")
			if o.name != "public" {
				add("aervium_runtime", "USAGE")
				add("aervium_migrator", "USAGE")
			}
			if o.name == "aervium_bookkeeping" {
				add("aervium_bookkeeping_executor", "USAGE")
			}
		case "table":
			for _, role := range privilegeRoles {
				for _, perm := range privilegeTableNames {
					if privilegeTableAllowed(o.name, role, perm) {
						add(role, perm)
					}
				}
			}
		case "column":
			for _, role := range privilegeRoles {
				if role != "aervium_storage_owner" && privilegeIn(o.subname, privilegeUpdates(o.name, role)) {
					add(role, "UPDATE")
				}
			}
		case "row":
			add(o.owner, "USAGE")
		case "array":
			add(o.owner, "USAGE")
			add("PUBLIC", "USAGE")
		case "function":
			add(o.owner, "EXECUTE")
			add("aervium_runtime", "EXECUTE")
			add("aervium_migrator", "EXECUTE")
		}
	}
	return out
}
func privilegeEntryValid(r map[string]any, expected map[string]bool) bool {
	public, ok := r["is_public"].(bool)
	if !ok || !flag(r["grantable"], false) {
		return false
	}
	grantee := "PUBLIC"
	if public {
		if r["grantee"] != nil {
			return false
		}
	} else {
		var valid bool
		grantee, valid = r["grantee"].(string)
		if !valid || grantee == "" {
			return false
		}
	}
	return expected[privilegeEntryKey(privilegeObjectFrom(r), privilegeString(r, "grantor"), grantee, privilegeString(r, "privilege"))]
}
func privilegeObjectRightValid(r map[string]any) bool {
	kind, schema, n, role, perm := privilegeString(r, "kind"), privilegeString(r, "schema"), privilegeString(r, "name"), privilegeString(r, "role"), privilegeString(r, "privilege")
	if !privilegeIn(role, privilegeRoles) {
		return false
	}
	allowed, grant := false, false
	switch kind {
	case "database":
		if schema != "" || n != "target_database" || !privilegeIn(perm, []string{"CONNECT", "CREATE", "TEMPORARY"}) {
			return false
		}
		allowed = perm == "CONNECT" && (role == "aervium_runtime" || role == "aervium_migrator")
	case "schema":
		if schema != "" || !privilegeIn(n, schemas[:]) || !privilegeIn(perm, []string{"USAGE", "CREATE"}) {
			return false
		}
		grant = role == "aervium_storage_owner" && n != "public"
		allowed = grant || perm == "USAGE" && ((role == "aervium_runtime" || role == "aervium_migrator") && n != "public" || role == "aervium_bookkeeping_executor" && n == "aervium_bookkeeping")
	case "row", "array":
		if tables[n] != schema || schema == "" || perm != "USAGE" {
			return false
		}
		allowed = role == "aervium_storage_owner"
		grant = allowed
	case "function":
		if schema != "aervium_bookkeeping" || !privilegeIn(n, []string{"reserve_attempt", "advance_time"}) || perm != "EXECUTE" {
			return false
		}
		allowed = role != "aervium_storage_owner"
		grant = role == "aervium_bookkeeping_executor"
	default:
		return false
	}
	return flag(r["allowed"], allowed) && flag(r["grantable"], grant)
}
func privilegeDefaultValid(r map[string]any, entry bool) bool {
	creator := privilegeString(r, "creator")
	class := privilegeString(r, "class")
	if !privilegeIn(creator, []string{"aervium_storage_owner", "aervium_bookkeeping_executor"}) || !privilegeIn(class, []string{"f", "T"}) || !flag(r["is_global"], true) || r["schema"] != nil {
		return false
	}
	if !entry {
		return flag(r["acl_default"], false) && textInt(r["acl_length"], 1)
	}
	perm := "EXECUTE"
	if class == "T" {
		perm = "USAGE"
	}
	return text(r["grantor"], creator) && flag(r["is_public"], false) && text(r["grantee"], creator) && text(r["privilege"], perm) && flag(r["grantable"], false)
}
