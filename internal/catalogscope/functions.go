// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	_ "embed"
	"encoding/hex"
	"sort"
)

// Fixed additional disposable projections, not the frozen R00-R03 worker wire.
// All three use one original caller-owned prepared snapshot and deadline.
//
//go:embed queries/f00.sql
var f00 string

//go:embed queries/f01.sql
var f01 string

//go:embed queries/f02.sql
var f02 string

// Exact AS $body$ bytes from the admitted bookkeeping schema and install.psql.
const reserveBody = `
    UPDATE aervium_bookkeeping.encryption_attempt AS a
       SET attempts = a.attempts + 1
     WHERE a.environment_id = $1 AND a.account_id = $2
       AND a.wrapping_key_id = $3 AND a.attempts < 16777216
    RETURNING a.environment_id, a.account_id, a.wrapping_key_id, a.attempts;
`

// Exact AS $body$ bytes from the admitted bookkeeping schema and install.psql.
const advanceBody = `
    UPDATE aervium_bookkeeping.decision_watermark AS w
       SET utc_seconds = $3, nanoseconds = $4
     WHERE w.environment_id = $1 AND w.account_id = $2
       AND $3 BETWEEN 0 AND 253402300799
       AND $4 BETWEEN 0 AND 999999999
       AND (w.utc_seconds, w.nanoseconds) <= ($3, $4)
    RETURNING w.environment_id, w.account_id, w.utc_seconds, w.nanoseconds;
`

var functionColumns = [...][]string{
	{"schema", "name", "owner", "language", "kind", "security_definer", "strict", "leakproof", "returns_set", "volatility", "parallel", "cost", "rows", "input_count", "input_dimensions", "input_lower", "input_length", "all_dimensions", "all_lower", "all_length", "modes_dimensions", "modes_lower", "modes_length", "names_dimensions", "names_lower", "names_length", "result_schema", "result_name", "variadic_absent", "variadic_schema", "variadic_name", "support_absent", "support_schema", "support_name", "transforms_absent", "default_count", "defaults_absent", "parsed_body_absent", "binary_absent", "body_within_limit", "body_hex", "config_dimensions", "config_lower", "config_length", "config0", "acl_default", "acl_empty", "runtime_execute", "runtime_grant", "migrator_execute", "migrator_grant"},
	{"schema", "function", "position", "type_schema", "type_name", "mode", "name", "input_schema", "input_name"},
	{"schema", "function", "grantor", "is_public", "grantee", "privilege", "grantable"},
}
var functionCaps = [...]int{2, 15, 6}

func functionQueryText(index int) (string, bool) {
	q := [...]string{f00, f01, f02}
	if index < 0 || index >= len(q) {
		return "", false
	}
	return q[index], true
}
func functionInt(r map[string]any, key string, want int64) bool {
	v, ok := r[key].(int64)
	return ok && v == want
}
func functionName(r map[string]any, key string) string { s, _ := r[key].(string); return s }
func functionKnown(n string) bool                      { return n == "reserve_attempt" || n == "advance_time" }
func functionArity(n string) int64 {
	if n == "reserve_attempt" {
		return 3
	}
	if n == "advance_time" {
		return 4
	}
	return 0
}
func functionMetadataValid(r map[string]any) bool {
	n := functionName(r, "name")
	count := functionArity(n)
	if count == 0 || len(r) != len(functionColumns[0]) || !text(r["schema"], "aervium_bookkeeping") || !text(r["owner"], "aervium_bookkeeping_executor") || !text(r["language"], "sql") || !text(r["kind"], "f") || !text(r["result_schema"], "pg_catalog") || !text(r["result_name"], "record") || !text(r["volatility"], "v") || !text(r["parallel"], "u") || !text(r["cost"], "100") || !text(r["rows"], "1000") {
		return false
	}
	for _, key := range []string{"security_definer", "strict", "returns_set", "variadic_absent", "support_absent", "transforms_absent", "defaults_absent", "parsed_body_absent", "binary_absent", "body_within_limit", "runtime_execute", "migrator_execute"} {
		if !flag(r[key], true) {
			return false
		}
	}
	for _, key := range []string{"leakproof", "acl_default", "acl_empty", "runtime_grant", "migrator_grant"} {
		if !flag(r[key], false) {
			return false
		}
	}
	for _, key := range []string{"variadic_schema", "variadic_name", "support_schema", "support_name"} {
		v, ok := r[key]
		if !ok || v != nil {
			return false
		}
	}
	if !functionInt(r, "input_count", count) || !functionInt(r, "input_dimensions", 1) || !functionInt(r, "input_lower", 0) || !functionInt(r, "input_length", count) || !functionInt(r, "default_count", 0) {
		return false
	}
	for _, prefix := range []string{"all_", "modes_", "names_"} {
		if !functionInt(r, prefix+"dimensions", 1) || !functionInt(r, prefix+"lower", 1) || !functionInt(r, prefix+"length", count+4) {
			return false
		}
	}
	if !functionInt(r, "config_dimensions", 1) || !functionInt(r, "config_lower", 1) || !functionInt(r, "config_length", 1) || !text(r["config0"], "search_path=pg_catalog, pg_temp") {
		return false
	}
	body := reserveBody
	if n == "advance_time" {
		body = advanceBody
	}
	return text(r["body_hex"], hex.EncodeToString([]byte(body)))
}
func functionArgumentValid(r map[string]any) bool {
	for _, key := range functionColumns[1] {
		if _, ok := r[key]; !ok {
			return false
		}
	}
	n := functionName(r, "function")
	count := functionArity(n)
	pos, ok := r["position"].(int64)
	if count == 0 || len(r) != len(functionColumns[1]) || !text(r["schema"], "aervium_bookkeeping") || !ok || pos < 1 || pos > count+4 || !text(r["type_schema"], "pg_catalog") {
		return false
	}
	types := []string{"bytea", "bytea", "bytea", "bytea", "bytea", "bytea", "int4"}
	names := []string{"", "", "", "environment_id", "account_id", "wrapping_key_id", "ordinal"}
	if n == "advance_time" {
		types = []string{"bytea", "bytea", "int8", "int4", "bytea", "bytea", "int8", "int4"}
		names = []string{"", "", "", "", "environment_id", "account_id", "utc_seconds", "nanoseconds"}
	}
	at := int(pos - 1)
	mode := "i"
	if pos > count {
		mode = "t"
	}
	if !text(r["type_name"], types[at]) || !text(r["name"], names[at]) || !text(r["mode"], mode) {
		return false
	}
	if pos <= count {
		return text(r["input_schema"], "pg_catalog") && text(r["input_name"], types[at])
	}
	return r["input_schema"] == nil && r["input_name"] == nil
}
func functionACLValid(r map[string]any) bool {
	if len(r) != len(functionColumns[2]) || !text(r["schema"], "aervium_bookkeeping") || !functionKnown(functionName(r, "function")) || !text(r["grantor"], "aervium_bookkeeping_executor") || !flag(r["is_public"], false) || !text(r["privilege"], "EXECUTE") || !flag(r["grantable"], false) {
		return false
	}
	n := functionName(r, "grantee")
	return n == "aervium_bookkeeping_executor" || n == "aervium_runtime" || n == "aervium_migrator"
}
func collectFunctionQuery(ctx context.Context, s Session, index int) (records []map[string]any, err error) {
	if !live(ctx) {
		return nil, ErrQuery
	}
	q, _ := functionQueryText(index)
	rows, e := s.Query(ctx, q)
	if rows != nil {
		defer func() {
			before := rows.Err()
			if rows.Close() != nil {
				err = ErrCleanup
			} else if err != ErrCleanup && (before != nil || rows.Err() != nil || !live(ctx)) {
				err = ErrQuery
			}
		}()
	}
	if e != nil || rows == nil || !live(ctx) {
		return nil, ErrQuery
	}
	names, e := rows.Columns()
	if e != nil || !equalStrings(names, functionColumns[index]) || !live(ctx) {
		return nil, ErrObservation
	}
	for rows.Next() {
		if !live(ctx) || len(records) >= functionCaps[index] {
			return nil, ErrObservation
		}
		cells := make([]any, len(names))
		dest := make([]any, len(names))
		for i := range cells {
			dest[i] = &cells[i]
		}
		if rows.Scan(dest...) != nil || !live(ctx) {
			return nil, ErrQuery
		}
		r := make(map[string]any, len(names))
		for i, n := range names {
			r[n] = cells[i]
		}
		valid := false
		switch index {
		case 0:
			valid = functionMetadataValid(r)
		case 1:
			valid = functionArgumentValid(r)
		case 2:
			valid = functionACLValid(r)
		}
		if !valid {
			return nil, ErrObservation
		}
		records = append(records, r)
	}
	if !live(ctx) {
		return nil, ErrQuery
	}
	return records, nil
}

// collectFunctionRecords closes every returned Rows, including query errors, but
// NEVER the Session: only outer Collect owns that original cleanup obligation.
// No new timeout, native authority, baseline or expected OID is manufactured.
func collectFunctionRecords(ctx context.Context, s Session) ([]map[string]any, error) {
	if s == nil || !live(ctx) {
		return nil, ErrQuery
	}
	var all [3][]map[string]any
	for i := range all {
		rows, e := collectFunctionQuery(ctx, s, i)
		if e != nil {
			return nil, e
		}
		if len(rows) != functionCaps[i] {
			return nil, ErrObservation
		}
		all[i] = rows
	}
	out := make([]map[string]any, 0, 2)
	seen := map[string]bool{}
	for _, r := range all[0] {
		n := functionName(r, "name")
		if seen[n] {
			return nil, ErrObservation
		}
		seen[n] = true
		r["arguments"] = []any{}
		r["configuration"] = []any{r["config0"]}
		r["acl"] = []any{}
		positions := map[int64]bool{}
		args := []map[string]any{}
		for _, a := range all[1] {
			if !text(a["function"], n) {
				continue
			}
			pos := a["position"].(int64)
			if positions[pos] {
				return nil, ErrObservation
			}
			positions[pos] = true
			args = append(args, a)
		}
		if int64(len(args)) != functionArity(n)+4 {
			return nil, ErrObservation
		}
		sort.Slice(args, func(i, j int) bool { return args[i]["position"].(int64) < args[j]["position"].(int64) })
		for _, a := range args {
			r["arguments"] = append(r["arguments"].([]any), a)
		}
		aclseen := map[string]bool{}
		acl := []map[string]any{}
		for _, a := range all[2] {
			if !text(a["function"], n) {
				continue
			}
			g := functionName(a, "grantee")
			if aclseen[g] {
				return nil, ErrObservation
			}
			aclseen[g] = true
			acl = append(acl, a)
		}
		if len(acl) != 3 {
			return nil, ErrObservation
		}
		sort.Slice(acl, func(i, j int) bool { return functionName(acl[i], "grantee") < functionName(acl[j], "grantee") })
		for _, a := range acl {
			r["acl"] = append(r["acl"].([]any), a)
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return functionName(out[i], "name") < functionName(out[j], "name") })
	return out, nil
}

// functionRecordValid validates a complete detached function record. It does not
// establish the prepared session, original rows, native profile or product use.
func functionRecordValid(r map[string]any) bool {
	if len(r) != len(functionColumns[0])+3 {
		return false
	}
	meta := make(map[string]any, len(functionColumns[0]))
	for _, k := range functionColumns[0] {
		v, ok := r[k]
		if !ok {
			return false
		}
		meta[k] = v
	}
	if !functionMetadataValid(meta) {
		return false
	}
	config, ok := r["configuration"].([]any)
	if !ok || len(config) != 1 || config[0] != r["config0"] {
		return false
	}
	args, ok := r["arguments"].([]any)
	if !ok || int64(len(args)) != functionArity(functionName(r, "name"))+4 {
		return false
	}
	for i, value := range args {
		a, ok := value.(map[string]any)
		if !ok || !functionArgumentValid(a) || !text(a["function"], functionName(r, "name")) || !functionInt(a, "position", int64(i+1)) {
			return false
		}
	}
	acl, ok := r["acl"].([]any)
	if !ok || len(acl) != 3 {
		return false
	}
	previous := ""
	for _, value := range acl {
		a, ok := value.(map[string]any)
		if !ok || !functionACLValid(a) || !text(a["function"], functionName(r, "name")) {
			return false
		}
		name := functionName(a, "grantee")
		if name <= previous {
			return false
		}
		previous = name
	}
	return true
}
