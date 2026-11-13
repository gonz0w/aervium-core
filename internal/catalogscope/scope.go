// SPDX-License-Identifier: BSD-3-Clause

// Package catalogscope collects only a fixed disposable catalog discovery slice.
// Its detached artifacts are not complete catalogs, native profiles or authority
// to decrypt, execute state transactions or bind a product listener.
package catalogscope

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

type Session = catalogroles.Session
type Rows = catalogroles.Rows

var (
	ErrObservation = errors.New("catalog scope observation rejected")
	ErrQuery       = errors.New("catalog scope query incomplete")
	ErrCleanup     = errors.New("catalog scope cleanup unconfirmed")
)

// Result is detached qualification metadata; Bytes and SHA256 confer no custody.
type Result struct {
	Bytes  []byte
	SHA256 [32]byte
}

// Exact qualification-only SQL. There is no dynamic SQL or configurable query.
//
//go:embed queries/s00.sql
var s00 string

//go:embed queries/s01.sql
var s01 string

//go:embed queries/s02.sql
var s02 string

//go:embed queries/s03.sql
var s03 string

//go:embed queries/s04.sql
var s04 string

//go:embed queries/s05.sql
var s05 string

//go:embed queries/s06.sql
var s06 string

const profile = "pg18.6-fixture-scope-v1"

// These are candidate engineering ceilings, not measured native/RSS budgets.
// The five variable database locale strings are hex of at most4096 UTF-8 bytes.
// No generated-object cardinality is inferred from these limits.
var limits = catalogbytes.Limits{Bytes: 65536, Depth: 4, Nodes: 2048, Container: 32, String: 8192}

var columns = [...][]string{
	{"peer", "identity_equal", "target_equal", "version_equal", "flush_equal"},
	{"owner", "encoding", "locale_provider", "locale_within_limit", "collate_hex", "ctype_hex", "locale_hex", "rules_hex", "version_hex", "tablespace", "is_template", "allow_connections", "connection_limit", "acl_default", "acl_empty", "runtime_connect", "migrator_connect", "runtime_create_temp", "migrator_create_temp"},
	{"name", "owner", "acl_default", "acl_empty", "runtime_usage", "migrator_usage", "runtime_create", "migrator_create", "executor_usage", "executor_create"},
	{"kind", "name", "grantor", "is_public", "grantee", "privilege", "grantable"},
	{"schema", "name", "owner", "kind", "persistence"},
	{"schema", "name", "owner", "kind", "argument_count", "argument0_schema", "argument0_name", "argument1_schema", "argument1_name", "argument2_schema", "argument2_name", "argument3_schema", "argument3_name"},
	{"forbidden"},
}

var familyNames = [...]string{"database", "schemas", "acl", "tables", "functions"}
var rowCaps = [...]int{1, 1, 6, 28, 18, 2, 0}
var schemas = [...]string{"aervium_audit", "aervium_bookkeeping", "aervium_endpoint", "aervium_identity", "aervium_manifest", "public"}

// #nosec G101 -- These are public PostgreSQL relation-to-schema identifiers from the admitted installation SQL; no value is credential or key material.
var tables = map[string]string{
	"account_anchor": "aervium_bookkeeping", "wrapping_key_lifetime": "aervium_bookkeeping", "encryption_attempt": "aervium_bookkeeping", "decision_watermark": "aervium_bookkeeping",
	"object_lifetime": "aervium_identity", "account_state": "aervium_identity", "live_principal": "aervium_identity", "inline_policy": "aervium_identity", "trust_binding": "aervium_identity", "live_credential": "aervium_identity", "credential_secret": "aervium_identity",
	"audit_event": "aervium_audit", "export_state": "aervium_audit", "record_lifetime": "aervium_endpoint", "certificate": "aervium_endpoint", "live_secret": "aervium_endpoint", "active_state": "aervium_endpoint", "installation": "aervium_manifest",
}

// QueryText exposes only immutable statement bytes for a later private adapter.
// The existing four-query catalogworker protocol does not implement this slice.
func QueryText(index int) (string, bool) {
	q := [...]string{s00, s01, s02, s03, s04, s05, s06}
	if index < 0 || index >= len(q) {
		return "", false
	}
	return q[index], true
}

func live(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}

// Collect consumes one exclusively held prepared qualification session, using
// the existing fixed fixture database and actual runtime/migrator peer names.
// The trusted adapter must establish target custody, fixed settings and a coherent
// read-only snapshot before entry. All seven queries share ONE five-second budget
// captured before the first callback (or an earlier original deadline). Every
// returned Rows and Session is synchronously closed, including query failures.
// Cleanup uncertainty returns no artifact and must retain original owner custody.
// Cancellation cannot interrupt an arbitrary blocked adapter or prove its exit.
func Collect(ctx context.Context, peer string, session Session) (result Result, err error) {
	if session == nil {
		return Result{}, ErrObservation
	}
	valid := ctx != nil && (peer == "aervium_runtime" || peer == "aervium_migrator")
	if !valid {
		if session.Close() != nil {
			return Result{}, ErrCleanup
		}
		return Result{}, ErrObservation
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var families [5][]map[string]any
	defer func() {
		if session.Close() != nil {
			err = ErrCleanup
		}
		if err == nil && !live(work) {
			err = ErrQuery
		}
		if err == nil {
			result, err = encode(families)
			if err == nil && !live(work) {
				err = ErrQuery
			}
		}
		if err != nil {
			result = Result{}
		}
	}()
	for i := range columns {
		var records []map[string]any
		records, err = collectQuery(work, session, i, peer)
		if err != nil {
			return
		}
		captureScopeFamily(&families, i, records)
	}
	return
}

func collectQuery(ctx context.Context, s Session, index int, peer string) (records []map[string]any, err error) {
	if !live(ctx) {
		return nil, ErrQuery
	}
	q, _ := QueryText(index)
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
	if e != nil || !equalStrings(names, columns[index]) || !live(ctx) {
		return nil, ErrObservation
	}
	for rows.Next() {
		if !live(ctx) || len(records) >= rowCaps[index] {
			return nil, ErrObservation // expected+1/first denial row is not scanned.
		}
		cells := make([]any, len(names))
		dest := make([]any, len(names))
		for i := range cells {
			dest[i] = &cells[i]
		}
		if rows.Scan(dest...) != nil || !live(ctx) {
			return nil, ErrQuery
		}
		record := make(map[string]any, len(names))
		for i, name := range names {
			record[name] = cells[i]
		}
		if !recordValid(index, record, peer) {
			return nil, ErrObservation
		}
		records = append(records, record)
	}
	if !live(ctx) {
		return nil, ErrQuery
	}
	if index == 0 && len(records) != 1 || index == 6 && len(records) != 0 {
		return nil, ErrObservation
	}
	return records, nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func flag(v any, want bool) bool   { b, ok := v.(bool); return ok && b == want }
func text(v any, want string) bool { s, ok := v.(string); return ok && s == want }
func name(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) < 1 || len(s) > 63 {
		return false
	}
	for _, c := range []byte(s) {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}
func hexText(v any, nullable bool) bool {
	if v == nil {
		return nullable
	}
	s, ok := v.(string)
	if !ok || len(s) > 8192 || len(s)%2 != 0 || strings.ToLower(s) != s {
		return false
	}
	decoded, e := hex.DecodeString(s)
	return e == nil && utf8.Valid(decoded)
}
func aclShape(r map[string]any) bool {
	_, ok := r["acl_default"].(bool)
	if !ok {
		return false
	}
	if flag(r["acl_default"], true) {
		return r["acl_empty"] == nil
	}
	_, ok = r["acl_empty"].(bool)
	return ok
}

func recordValid(index int, r map[string]any, peer string) bool {
	if len(r) != len(columns[index]) {
		return false
	}
	for _, key := range columns[index] {
		if _, ok := r[key]; !ok {
			return false
		}
	}
	switch index {
	case 0:
		return text(r["peer"], peer) && flag(r["identity_equal"], true) && flag(r["target_equal"], true) && flag(r["version_equal"], true) && flag(r["flush_equal"], true)
	case 1:
		limit, ok := r["connection_limit"].(int64)
		provider, _ := r["locale_provider"].(string)
		return text(r["owner"], "postgres") && name(r["encoding"]) && flag(r["locale_within_limit"], true) && (provider == "b" || provider == "c" || provider == "i") &&
			hexText(r["collate_hex"], false) && hexText(r["ctype_hex"], false) && hexText(r["locale_hex"], true) && hexText(r["rules_hex"], true) && hexText(r["version_hex"], true) && name(r["tablespace"]) &&
			flag(r["is_template"], false) && flag(r["allow_connections"], true) && ok && limit >= -1 && limit <= 2147483647 && aclShape(r) &&
			flag(r["runtime_connect"], true) && flag(r["migrator_connect"], true) && flag(r["runtime_create_temp"], false) && flag(r["migrator_create_temp"], false)
	case 2:
		n, _ := r["name"].(string)
		known := false
		for _, s := range schemas {
			known = known || n == s
		}
		owner := "aervium_storage_owner"
		if n == "public" {
			owner = "pg_database_owner"
		}
		return known && text(r["owner"], owner) && aclShape(r) && flag(r["runtime_usage"], n != "public") && flag(r["migrator_usage"], n != "public") &&
			flag(r["runtime_create"], false) && flag(r["migrator_create"], false) && flag(r["executor_usage"], n == "aervium_bookkeeping") && flag(r["executor_create"], false)
	case 3:
		return aclKey(r) != "" && flag(r["is_public"], false) && flag(r["grantable"], false)
	case 4:
		n, _ := r["name"].(string)
		return tables[n] != "" && text(r["schema"], tables[n]) && text(r["owner"], "aervium_storage_owner") && text(r["kind"], "r") && text(r["persistence"], "p")
	case 5:
		n, _ := r["name"].(string)
		want := []string{"bytea", "bytea", "bytea"}
		if n == "advance_time" {
			want = []string{"bytea", "bytea", "int8", "int4"}
		} else if n != "reserve_attempt" {
			return false
		}
		count, ok := r["argument_count"].(int64)
		if !ok || count != int64(len(want)) || !text(r["schema"], "aervium_bookkeeping") || !text(r["owner"], "aervium_bookkeeping_executor") || !text(r["kind"], "f") {
			return false
		}
		for i, prefix := range []string{"argument0_", "argument1_", "argument2_", "argument3_"} {
			if i < len(want) {
				if !text(r[prefix+"schema"], "pg_catalog") || !text(r[prefix+"name"], want[i]) {
					return false
				}
			} else if r[prefix+"schema"] != nil || r[prefix+"name"] != nil {
				return false
			}
		}
		return true
	}
	return false
}

// aclKey enforces source-derived grant tuples, independently of observed hashes.
// public's owner tuple presence is captured, not inferred from an implicit right.
func aclKey(r map[string]any) string {
	kind, _ := r["kind"].(string)
	n, _ := r["name"].(string)
	grantor, _ := r["grantor"].(string)
	grantee, _ := r["grantee"].(string)
	privilege, _ := r["privilege"].(string)
	owner := "aervium_storage_owner"
	if kind == "database" && n == "target_database" {
		owner = "postgres"
	} else if kind == "schema" {
		known := false
		for _, s := range schemas {
			known = known || s == n
		}
		if !known {
			return ""
		}
		if n == "public" {
			owner = "pg_database_owner"
		}
	} else {
		return ""
	}
	allowed := grantor == owner && grantee == owner && (privilege == "CREATE" || kind == "database" && (privilege == "CONNECT" || privilege == "TEMPORARY") || kind == "schema" && privilege == "USAGE")
	allowed = allowed || grantor == owner && (grantee == "aervium_runtime" || grantee == "aervium_migrator") && (kind == "database" && privilege == "CONNECT" || kind == "schema" && n != "public" && privilege == "USAGE")
	allowed = allowed || grantor == owner && kind == "schema" && n == "aervium_bookkeeping" && grantee == "aervium_bookkeeping_executor" && privilege == "USAGE"
	if !allowed {
		return ""
	}
	return kind + "/" + n + "/" + grantor + "/" + grantee + "/" + privilege
}

func key(index int, r map[string]any) string {
	if index == 1 {
		return "target_database"
	}
	if index == 3 {
		return aclKey(r)
	}
	if n, ok := r["name"].(string); ok {
		return n
	}
	return ""
}

func encode(families [5][]map[string]any) (Result, error) {
	value := map[string]any{"profile": profile, "scope_contract": int64(1)}
	for f, records := range families {
		index := f + 1
		if index != 3 && len(records) != rowCaps[index] || len(records) > rowCaps[index] {
			return Result{}, ErrObservation
		}
		seen := make(map[string]bool, len(records))
		for _, record := range records {
			k := key(index, record)
			if !recordValid(index, record, "") || k == "" || seen[k] {
				return Result{}, ErrObservation
			}
			seen[k] = true
		}
		if index == 3 && !completeACL(seen) {
			return Result{}, ErrObservation
		}
		sort.Slice(records, func(i, j int) bool { return key(index, records[i]) < key(index, records[j]) })
		array := make([]any, len(records))
		for i, record := range records {
			array[i] = record
		}
		value[familyNames[f]] = array
	}
	b, e := catalogbytes.Encode(value, limits)
	if e != nil {
		return Result{}, ErrObservation
	}
	h, e := catalogbytes.Digest(b, limits)
	if e != nil {
		return Result{}, ErrObservation
	}
	return Result{Bytes: b, SHA256: h}, nil
}

func completeACL(seen map[string]bool) bool {
	for _, kind := range []string{"database", "schema"} {
		names := []string{"target_database"}
		if kind == "schema" {
			names = schemas[:5]
		}
		for _, n := range names {
			owner, privilege := "aervium_storage_owner", "USAGE"
			if kind == "database" {
				owner, privilege = "postgres", "CONNECT"
			}
			for _, role := range []string{owner, "aervium_runtime", "aervium_migrator"} {
				if !seen[kind+"/"+n+"/"+owner+"/"+role+"/"+privilege] {
					return false
				}
			}
			if !seen[kind+"/"+n+"/"+owner+"/"+owner+"/CREATE"] || kind == "database" && !seen[kind+"/"+n+"/"+owner+"/"+owner+"/TEMPORARY"] {
				return false
			}
		}
	}
	return seen["schema/aervium_bookkeeping/aervium_storage_owner/aervium_bookkeeping_executor/USAGE"]
}

// Compare validates both complete scope artifacts semantically before exact-byte
// comparison. It ignores neither fields nor ordering; no supplied digest is used
// as evidence. Its expected argument is a review artifact, NOT installed authority.
func Compare(expected, observed []byte) error {
	for _, b := range [][]byte{expected, observed} {
		if validateArtifact(b) != nil {
			return ErrObservation
		}
	}
	if !bytes.Equal(expected, observed) {
		return ErrObservation
	}
	return nil
}

func validateArtifact(b []byte) error {
	if catalogbytes.Validate(b, limits) != nil {
		return ErrObservation
	}
	var obj map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&obj) != nil || len(obj) != 7 || obj["profile"] != profile || obj["scope_contract"] != json.Number("1") {
		return ErrObservation
	}
	var families [5][]map[string]any
	for i, family := range familyNames {
		array, ok := obj[family].([]any)
		if !ok || len(array) > rowCaps[i+1] {
			return ErrObservation
		}
		for _, value := range array {
			r, ok := value.(map[string]any)
			if !ok {
				return ErrObservation
			}
			for k, v := range r {
				if n, ok := v.(json.Number); ok {
					integer, e := n.Int64()
					if e != nil {
						return ErrObservation
					}
					r[k] = integer
				}
			}
			families[i] = append(families[i], r)
		}
	}
	result, e := encode(families)
	if e != nil || !bytes.Equal(result.Bytes, b) {
		return ErrObservation
	}
	return nil
}

// Fixed query-to-family mapping avoids index arithmetic at the trust boundary.
// Context and denial rows (0 and 6) intentionally never become descriptor data.
func captureScopeFamily(families *[5][]map[string]any, index int, records []map[string]any) {
	switch index {
	case 1:
		families[0] = records
	case 2:
		families[1] = records
	case 3:
		families[2] = records
	case 4:
		families[3] = records
	case 5:
		families[4] = records
	}
}
