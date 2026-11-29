// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"strconv"
	"strings"
)

// Validates BOTH independently supplied artifacts. It checks source-known shape
// without accepting an observation as its own expected native catalog baseline.
func structureRecordsValid(all map[string][]map[string]any) bool {
	families := []string{"constraints", "indexes", "generated", "triggers", "dependencies", "denials"}
	caps := []int{512, 256, 18, 512, 4096, 1}
	if len(all) != len(families) {
		return false
	}
	for i, f := range families {
		records, ok := all[f]
		if !ok || len(records) > caps[i] {
			return false
		}
		seen := map[string]bool{}
		for _, r := range records {
			valid := false
			switch f {
			case "constraints":
				valid = structureConstraintValid(r)
			case "indexes":
				valid = structureIndexValid(r)
			case "generated":
				valid = structureGeneratedValid(r)
			case "triggers":
				valid = structureTriggerValid(r)
			case "dependencies":
				valid = structureDependencyValid(r)
			case "denials":
				valid = structureFields(r, 9, "") && flag(r["forbidden_structure"], false)
			}
			if !valid {
				return false
			}
			key := structureKey(f, r)
			if seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	if len(all["generated"]) != 18 || len(all["denials"]) != 1 {
		return false
	}
	constraints := map[string]map[string]any{}
	indexes := map[string]map[string]any{}
	generated := map[string]bool{}
	checks := map[string]int{}
	keyMatches := map[string]map[int]bool{}
	notNull := map[string]map[string]bool{}
	for _, r := range all["constraints"] {
		key := structureKey("constraints", r)
		constraints[key] = r
		table := structureTable(r["relation"])
		kind := stringCell(r, "kind")
		cols, foreign := structureKeyColumns(r)
		if kind == "c" {
			checks[table]++
			continue
		}
		if kind == "n" {
			if notNull[table] == nil {
				notNull[table] = map[string]bool{}
			}
			if notNull[table][cols] {
				return false
			}
			found := false
			for _, c := range relationExpectedColumns(table) {
				if c.name == cols && c.notNull {
					found = true
				}
			}
			if !found {
				return false
			}
			notNull[table][cols] = true
			continue
		}
		expected := structureExpectedKeys[table]
		matched := -1
		for i, e := range expected {
			if kind == e.kind && cols == e.columns && stringCell(r, "referenced_relation") == e.referenced && foreign == e.foreign {
				matched = i
				break
			}
		}
		if matched < 0 {
			return false
		}
		if keyMatches[table] == nil {
			keyMatches[table] = map[int]bool{}
		}
		if keyMatches[table][matched] {
			return false
		}
		keyMatches[table][matched] = true
	}
	for table := range tables {
		if checks[table] != structureExpectedChecks[table] || len(keyMatches[table]) != len(structureExpectedKeys[table]) {
			return false
		}
		for _, c := range relationExpectedColumns(table) {
			if c.notNull && !notNull[table][c.name] {
				return false
			}
		}
	}
	for _, r := range all["indexes"] {
		indexes[stringCell(r, "name")] = r
	}
	expectedIndex := map[string]bool{}
	for _, r := range all["constraints"] {
		kind := stringCell(r, "kind")
		if kind != "p" && kind != "u" && kind != "f" {
			continue
		}
		i := indexes[stringCell(r, "backing_index")]
		if i == nil {
			return false
		}
		cols, foreign := structureKeyColumns(r)
		wantRelation := stringCell(r, "relation")
		if kind == "f" {
			cols = foreign
			wantRelation = stringCell(r, "referenced_relation")
		}
		if !text(i["relation"], wantRelation) || !flag(i["expressions_absent"], true) || !flag(i["predicate_absent"], true) || structureIndexColumns(i) != cols {
			return false
		}
		if kind != "f" {
			name := stringCell(i, "name")
			if expectedIndex[name] || !flag(i["primary"], kind == "p") {
				return false
			}
			expectedIndex[name] = true
		}
	}
	// Source-defined expression/partial indexes remain named; exact deparse bytes
	// are captured and later compared against independently reviewed native bytes.
	for _, e := range []struct {
		name, relation, cols string
		expr, pred           bool
	}{{"aervium_identity.live_principal_name", "aervium_identity.live_principal", "environment_id,account_id,kind,@", false, true}, {"aervium_identity.live_session_slot", "aervium_identity.live_credential", "environment_id,account_id,live_slot", true, false}} {
		i := indexes[e.name]
		if i == nil || !text(i["relation"], e.relation) || structureIndexColumns(i) != e.cols || !flag(i["expressions_absent"], e.expr) || !flag(i["predicate_absent"], e.pred) || !flag(i["primary"], false) {
			return false
		}
		expectedIndex[e.name] = true
	}
	for _, r := range all["generated"] {
		parent := stringCell(r, "parent")
		present := flag(r["present"], true)
		generated[parent] = present
		if present {
			i := indexes["toast-index:"+parent]
			if i == nil || !flag(i["generated"], true) || !flag(i["primary"], true) || structureIndexColumns(i) != "chunk_id,chunk_seq" || !flag(i["expressions_absent"], true) || !flag(i["predicate_absent"], true) {
				return false
			}
			expectedIndex["toast-index:"+parent] = true
		}
	}
	if len(expectedIndex) != len(indexes) {
		return false
	}
	// Exactly four nondeferrable NO ACTION RI slots per source FK. Names are not
	// keys: duplicate numeric trigger names cannot collapse the same semantic slot.
	slots := map[string]map[string]bool{}
	for _, t := range all["triggers"] {
		ck := stringCell(t, "constraint")
		c := constraints[ck]
		if c == nil || !text(c["kind"], "f") || !text(t["backing_index"], stringCell(c, "backing_index")) {
			return false
		}
		fn := stringCell(t, "function")
		own, ref := stringCell(c, "relation"), stringCell(c, "referenced_relation")
		if strings.HasPrefix(fn, "RI_FKey_noaction_") {
			own, ref = ref, own
		}
		if !text(t["relation"], own) || !text(t["referenced_relation"], ref) {
			return false
		}
		if slots[ck] == nil {
			slots[ck] = map[string]bool{}
		}
		if slots[ck][fn] {
			return false
		}
		slots[ck][fn] = true
	}
	for ck, c := range constraints {
		if text(c["kind"], "f") && len(slots[ck]) != 4 {
			return false
		}
	}
	return structureDependencyLinks(all, constraints, indexes, generated)
}
func structureKeyColumns(r map[string]any) (string, string) {
	var a, b []string
	keys, _ := r["keys"].([]any)
	for _, v := range keys {
		k, ok := v.(map[string]any)
		if !ok {
			return "", ""
		}
		a = append(a, stringCell(k, "column_name"))
		if k["referenced_column"] != nil {
			b = append(b, stringCell(k, "referenced_column"))
		}
	}
	return strings.Join(a, ","), strings.Join(b, ",")
}
func structureIndexColumns(r map[string]any) string {
	var out []string
	keys, _ := r["keys"].([]any)
	for _, v := range keys {
		k, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		c := stringCell(k, "column_name")
		if flag(k["expression"], true) {
			c = "@"
		}
		out = append(out, c)
	}
	return strings.Join(out, ",")
}
func structureDependencyLinks(all map[string][]map[string]any, cons, ix map[string]map[string]any, toast map[string]bool) bool {
	objects := map[string]map[string]bool{}
	add := func(kind, key string, cols map[string]bool) { objects[kind+":"+key] = cols }
	for table, ns := range tables {
		key := ns + "." + table
		cols := map[string]bool{}
		for _, c := range relationExpectedColumns(table) {
			cols[c.name] = true
		}
		add("relation", key, cols)
		add("type", "row:"+key, nil)
		add("type", "array:"+key, nil)
		add("namespace", ns, nil)
		if toast[key] {
			add("relation", "toast:"+key, map[string]bool{"chunk_id": true, "chunk_seq": true, "chunk_data": true})
		}
	}
	for k, r := range ix {
		cols := map[string]bool{}
		keys, _ := r["keys"].([]any)
		for _, v := range keys {
			k, _ := v.(map[string]any)
			cols[stringCell(k, "attribute_name")] = true
		}
		add("index", k, cols)
	}
	for k := range cons {
		add("constraint", k, nil)
	}
	for _, r := range all["triggers"] {
		key := stringCell(r, "constraint") + "/" + stringCell(r, "relation") + "/" + strconv.FormatInt(intCell(r, "bits"), 10) + "/pg_catalog." + stringCell(r, "function") + "()"
		add("trigger", key, nil)
	}
	for _, key := range []string{"aervium_bookkeeping.reserve_attempt(pg_catalog.bytea,pg_catalog.bytea,pg_catalog.bytea)", "aervium_bookkeeping.advance_time(pg_catalog.bytea,pg_catalog.bytea,pg_catalog.int8,pg_catalog.int4)"} {
		add("function", key, nil)
	}
	edges := map[string]map[string]bool{}
	internal := map[string]bool{}
	for _, r := range all["dependencies"] {
		from, to := "", ""
		for _, p := range []string{"", "referenced_"} {
			kind := stringCell(r, p+"kind")
			key := kind + ":" + stringCell(r, p+"object")
			field := "column_name"
			if p != "" {
				field = "referenced_column"
			}
			if !strings.HasPrefix(kind, "builtin_") {
				cols, ok := objects[key]
				if !ok {
					return false
				}
				if r[field] != nil && !cols[stringCell(r, field)] {
					return false
				}
			}
			if p == "" {
				from = key
			} else {
				to = key
			}
		}
		if !strings.HasPrefix(stringCell(r, "kind"), "builtin_") && !strings.HasPrefix(stringCell(r, "referenced_kind"), "builtin_") {
			if edges[from] == nil {
				edges[from] = map[string]bool{}
			}
			edges[from][to] = true
		}
		if text(r["dependency"], "i") {
			internal[from+"->"+to] = true
		}
	}
	for table, ns := range tables {
		key := ns + "." + table
		if !internal["type:row:"+key+"->relation:"+key] || !internal["type:array:"+key+"->type:row:"+key] {
			return false
		}
	}
	for key, c := range cons {
		if text(c["kind"], "p") || text(c["kind"], "u") {
			if !internal["index:"+stringCell(c, "backing_index")+"->constraint:"+key] {
				return false
			}
		}
	}
	// Essential generated links are independently demanded, not inferred from
	// mere presence or erased by traversal deduplication.
	for parent, present := range toast {
		if present && !internal["relation:toast:"+parent+"->relation:"+parent] {
			return false
		}
	}
	for _, t := range all["triggers"] {
		key := stringCell(t, "constraint") + "/" + stringCell(t, "relation") + "/" + strconv.FormatInt(intCell(t, "bits"), 10) + "/pg_catalog." + stringCell(t, "function") + "()"
		if !internal["trigger:"+key+"->constraint:"+stringCell(t, "constraint")] {
			return false
		}
	}
	visiting, done := map[string]bool{}, map[string]bool{}
	var walk func(string) bool
	walk = func(k string) bool {
		if visiting[k] {
			return false
		}
		if done[k] {
			return true
		}
		visiting[k] = true
		for to := range edges[k] {
			if !walk(to) {
				return false
			}
		}
		visiting[k] = false
		done[k] = true
		return true
	}
	for k := range edges {
		if !walk(k) {
			return false
		}
	}
	return true
}
