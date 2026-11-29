// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import "strings"

var privilegeBuiltinTypes = strings.Fields("bool int2 int4 int8 bytea text record oid")
var privilegeTypeUses = strings.Fields("input output receive send modifier_input modifier_output analyze subscript")

func privilegeTypeValid(r map[string]any) bool {
	kind, n := privilegeString(r, "kind"), privilegeString(r, "name")
	schema, owner := tables[n], "aervium_storage_owner"
	switch kind {
	case "builtin":
		if !privilegeIn(n, privilegeBuiltinTypes) {
			return false
		}
		schema, owner = "pg_catalog", "postgres"
	case "row", "array":
		if schema == "" {
			return false
		}
	default:
		return false
	}
	if !text(r["schema"], schema) || !text(r["owner"], owner) || !flag(r["defined"], true) || !flag(r["not_null"], false) || !textInt(r["type_modifier"], -1) || !textInt(r["dimensions"], 0) || !flag(r["base_absent"], true) || !flag(r["default_absent"], true) || !flag(r["parsed_default_absent"], true) || !privilegeAbsent(r, "base_absent", "base_schema", "base_name") || !aclShape(r) {
		return false
	}
	if _, ok := r["preferred"].(bool); !ok {
		return false
	}
	if _, ok := r["by_value"].(bool); !ok {
		return false
	}
	length, ok := r["length"].(int64)
	if !ok || length < -2 || length > 8 {
		return false
	}
	if !text(r["delimiter"], ",") {
		return false
	}
	if !privilegeIn(privilegeString(r, "alignment"), []string{"c", "s", "i", "d"}) || !privilegeIn(privilegeString(r, "storage"), []string{"p", "e", "m", "x"}) {
		return false
	}
	if !privilegeAbsent(r, "relation_absent", "relation_schema", "relation_name") || !privilegeAbsent(r, "element_absent", "element_schema", "element_name") || !privilegeAbsent(r, "array_absent", "array_schema", "array_name") || !privilegeAbsent(r, "collation_absent", "collation_schema", "collation") {
		return false
	}
	switch kind {
	case "row":
		return text(r["type_kind"], "c") && text(r["category"], "C") && flag(r["relation_absent"], false) && text(r["relation_schema"], schema) && text(r["relation_name"], n) && flag(r["element_absent"], true) && flag(r["array_absent"], false) && text(r["array_schema"], schema) && text(r["array_name"], n) && flag(r["collation_absent"], true) && flag(r["acl_default"], false) && flag(r["acl_empty"], false)
	case "array":
		return text(r["type_kind"], "b") && text(r["category"], "A") && flag(r["relation_absent"], true) && flag(r["element_absent"], false) && text(r["element_schema"], schema) && text(r["element_name"], n) && flag(r["array_absent"], true) && flag(r["collation_absent"], true) && flag(r["acl_default"], true) && r["acl_empty"] == nil
	default:
		category := map[string]string{"bool": "B", "int2": "N", "int4": "N", "int8": "N", "bytea": "U", "text": "S", "record": "P", "oid": "N"}[n]
		typeKind := "b"
		if n == "record" {
			typeKind = "p"
		}
		return text(r["type_kind"], typeKind) && text(r["category"], category) && flag(r["relation_absent"], true) && flag(r["element_absent"], true) && flag(r["array_absent"], false) && text(r["array_schema"], "pg_catalog") && text(r["array_name"], n) && flag(r["collation_absent"], n != "text") && (n != "text" || text(r["collation_schema"], "pg_catalog") && text(r["collation"], "default"))
	}
}
func textInt(v any, want int64) bool { n, ok := v.(int64); return ok && n == want }
func privilegeTypeFunctionValid(r map[string]any) bool {
	use := privilegeString(r, "use")
	if !privilegeIn(use, privilegeTypeUses) {
		return false
	}
	absent, ok := r["absent"].(bool)
	if !ok {
		return false
	}
	names := []string{"function_schema", "function_name", "arguments_hex", "input_count", "arguments", "arguments_resolved", "result_schema", "result_name", "function_kind", "security_definer"}
	if absent {
		if use == "input" || use == "output" {
			return false
		}
		for _, n := range names {
			if r[n] != nil {
				return false
			}
		}
		return true
	}
	count, countOK := r["input_count"].(int64)
	args, argsOK := r["arguments"].(string)
	if !countOK || count < 0 || count > 16 || !argsOK || len(args) > 2048 || !flag(r["arguments_resolved"], true) {
		return false
	}
	var parts []string
	if args != "" {
		parts = strings.Split(args, ",")
	}
	if int64(len(parts)) != count {
		return false
	}
	for _, arg := range parts {
		if !strings.HasPrefix(arg, "pg_catalog.") || !structureIdentifier(strings.TrimPrefix(arg, "pg_catalog.")) {
			return false
		}
	}
	s, ok := r["arguments_hex"].(string)
	return ok && len(s) <= 2048 && hexText(s, false) && text(r["function_schema"], "pg_catalog") && name(r["function_name"]) && text(r["result_schema"], "pg_catalog") && name(r["result_name"]) && text(r["function_kind"], "f") && flag(r["security_definer"], false)
}
func privilegeCollationValid(r map[string]any) bool {
	if !text(r["schema"], "pg_catalog") || !text(r["owner"], "postgres") || !privilegeIn(privilegeString(r, "name"), []string{"C", "default"}) || !privilegeIn(privilegeString(r, "provider"), []string{"b", "c", "i", "d"}) || !flag(r["deterministic"], true) {
		return false
	}
	encoding, ok := r["encoding"].(int64)
	if !ok || encoding < -1 || encoding > 100 {
		return false
	}
	for _, f := range []string{"collcollate", "collctype", "colllocale", "collicurules", "collversion", "actual_version"} {
		if !privilegeHexPair(r, f) {
			return false
		}
	}
	return true
}
