// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var errScopePrivate = errors.New("not-for-output-catalog-canary")

type fakeRows struct {
	names                                               []string
	data                                                [][]any
	next, scans, closes                                 int
	columnErr, scanErr, rowErr, afterCloseErr, closeErr error
	closeHook                                           func()
}

func (r *fakeRows) Columns() ([]string, error) { return r.names, r.columnErr }
func (r *fakeRows) Next() bool                 { r.next++; return r.next <= len(r.data) }
func (r *fakeRows) Scan(out ...any) error {
	r.scans++
	if r.scanErr != nil {
		return r.scanErr
	}
	if r.next < 1 || r.next > len(r.data) || len(out) != len(r.data[r.next-1]) {
		return errScopePrivate
	}
	for i, v := range r.data[r.next-1] {
		*out[i].(*any) = v
	}
	return nil
}
func (r *fakeRows) Err() error {
	if r.closes > 0 && r.afterCloseErr != nil {
		return r.afterCloseErr
	}
	return r.rowErr
}
func (r *fakeRows) Close() error {
	r.closes++
	if r.closeHook != nil {
		r.closeHook()
	}
	return r.closeErr
}

type fakeSession struct {
	rows      [7]*fakeRows
	queries   []string
	contexts  []context.Context
	queryErr  [7]error
	nilRows   [7]bool
	closes    int
	closeErr  error
	queryHook func(int)
	closeHook func()
}

func (s *fakeSession) Query(ctx context.Context, sql string) (Rows, error) {
	i := len(s.queries)
	if i >= len(s.rows) || i > 0 && s.rows[i-1].closes != 1 {
		return nil, errScopePrivate
	}
	q, ok := QueryText(i)
	if !ok || q != sql {
		return nil, errScopePrivate
	}
	s.queries = append(s.queries, sql)
	s.contexts = append(s.contexts, ctx)
	if s.queryHook != nil {
		s.queryHook(i)
	}
	if s.nilRows[i] {
		return nil, s.queryErr[i]
	}
	return s.rows[i], s.queryErr[i]
}
func (s *fakeSession) Close() error {
	s.closes++
	if s.closeHook != nil {
		s.closeHook()
	}
	return s.closeErr
}

// Literal source-shaped observations, not an actual/native database profile.
// Locale metadata is deliberately illustrative; no locale is adopted by tests.
func clean(peer string) *fakeSession {
	s := &fakeSession{}
	for i, names := range []string{
		"peer identity_equal target_equal version_equal flush_equal",
		"owner encoding locale_provider locale_within_limit collate_hex ctype_hex locale_hex rules_hex version_hex tablespace is_template allow_connections connection_limit acl_default acl_empty runtime_connect migrator_connect runtime_create_temp migrator_create_temp",
		"name owner acl_default acl_empty runtime_usage migrator_usage runtime_create migrator_create executor_usage executor_create",
		"kind name grantor is_public grantee privilege grantable",
		"schema name owner kind persistence",
		"schema name owner kind argument_count argument0_schema argument0_name argument1_schema argument1_name argument2_schema argument2_name argument3_schema argument3_name",
		"forbidden",
	} {
		s.rows[i] = &fakeRows{names: strings.Fields(names)}
	}
	s.rows[0].data = [][]any{{peer, true, true, true, true}}
	s.rows[1].data = [][]any{{"postgres", "UTF8", "c", true, "43", "43", nil, nil, nil, "pg_default", false, true, int64(-1), false, false, true, true, false, false}}
	for _, name := range strings.Fields("aervium_manifest aervium_identity aervium_endpoint aervium_bookkeeping aervium_audit public") {
		owner := "aervium_storage_owner"
		if name == "public" {
			owner = "pg_database_owner"
		}
		s.rows[2].data = append(s.rows[2].data, []any{name, owner, false, false, name != "public", name != "public", false, false, name == "aervium_bookkeeping", false})
	}
	for _, line := range strings.Split(strings.TrimSpace(`
database target_database postgres postgres CONNECT
database target_database postgres postgres CREATE
database target_database postgres postgres TEMPORARY
database target_database postgres aervium_runtime CONNECT
database target_database postgres aervium_migrator CONNECT
schema public pg_database_owner pg_database_owner CREATE
schema public pg_database_owner pg_database_owner USAGE
schema aervium_audit aervium_storage_owner aervium_storage_owner CREATE
schema aervium_audit aervium_storage_owner aervium_storage_owner USAGE
schema aervium_audit aervium_storage_owner aervium_runtime USAGE
schema aervium_audit aervium_storage_owner aervium_migrator USAGE
schema aervium_bookkeeping aervium_storage_owner aervium_storage_owner CREATE
schema aervium_bookkeeping aervium_storage_owner aervium_storage_owner USAGE
schema aervium_bookkeeping aervium_storage_owner aervium_runtime USAGE
schema aervium_bookkeeping aervium_storage_owner aervium_migrator USAGE
schema aervium_bookkeeping aervium_storage_owner aervium_bookkeeping_executor USAGE
schema aervium_endpoint aervium_storage_owner aervium_storage_owner CREATE
schema aervium_endpoint aervium_storage_owner aervium_storage_owner USAGE
schema aervium_endpoint aervium_storage_owner aervium_runtime USAGE
schema aervium_endpoint aervium_storage_owner aervium_migrator USAGE
schema aervium_identity aervium_storage_owner aervium_storage_owner CREATE
schema aervium_identity aervium_storage_owner aervium_storage_owner USAGE
schema aervium_identity aervium_storage_owner aervium_runtime USAGE
schema aervium_identity aervium_storage_owner aervium_migrator USAGE
schema aervium_manifest aervium_storage_owner aervium_storage_owner CREATE
schema aervium_manifest aervium_storage_owner aervium_storage_owner USAGE
schema aervium_manifest aervium_storage_owner aervium_runtime USAGE
schema aervium_manifest aervium_storage_owner aervium_migrator USAGE
`), "\n") {
		p := strings.Fields(line)
		s.rows[3].data = append(s.rows[3].data, []any{p[0], p[1], p[2], false, p[3], p[4], false})
	}
	for _, line := range strings.Split(strings.TrimSpace(`
aervium_bookkeeping account_anchor
aervium_bookkeeping wrapping_key_lifetime
aervium_bookkeeping encryption_attempt
aervium_bookkeeping decision_watermark
aervium_identity object_lifetime
aervium_identity account_state
aervium_identity live_principal
aervium_identity inline_policy
aervium_identity trust_binding
aervium_identity live_credential
aervium_identity credential_secret
aervium_audit audit_event
aervium_audit export_state
aervium_endpoint record_lifetime
aervium_endpoint certificate
aervium_endpoint live_secret
aervium_endpoint active_state
aervium_manifest installation
`), "\n") {
		p := strings.Fields(line)
		s.rows[4].data = append(s.rows[4].data, []any{p[0], p[1], "aervium_storage_owner", "r", "p"})
	}
	s.rows[5].data = [][]any{
		{"aervium_bookkeeping", "reserve_attempt", "aervium_bookkeeping_executor", "f", int64(3), "pg_catalog", "bytea", "pg_catalog", "bytea", "pg_catalog", "bytea", nil, nil},
		{"aervium_bookkeeping", "advance_time", "aervium_bookkeeping_executor", "f", int64(4), "pg_catalog", "bytea", "pg_catalog", "bytea", "pg_catalog", "int8", "pg_catalog", "int4"},
	}
	return s
}

func collectOK(t *testing.T, s *fakeSession, peer string) Result {
	t.Helper()
	r, e := Collect(context.Background(), peer, s)
	if e != nil {
		t.Fatal(e)
	}
	if s.closes != 1 || len(s.queries) != 7 {
		t.Fatal("incomplete original query/cleanup sequence")
	}
	for _, row := range s.rows {
		if row.closes != 1 {
			t.Fatal("rows not joined")
		}
	}
	return r
}

func TestScopePureCompleteAndIndependentCanonicalOracle(t *testing.T) {
	s := clean("aervium_runtime")
	r := collectOK(t, s, "aervium_runtime")
	if sha256.Sum256(r.Bytes) != r.SHA256 {
		t.Fatal("wrong exact byte digest")
	}
	var decoded map[string]any
	d := json.NewDecoder(bytes.NewReader(r.Bytes))
	d.UseNumber()
	if d.Decode(&decoded) != nil || len(decoded) != 7 || decoded["scope_contract"] != json.Number("1") || decoded["profile"] != "pg18.6-fixture-scope-v1" {
		t.Fatal("wrong explicit artifact shape")
	}
	for family, count := range map[string]int{"database": 1, "schemas": 6, "acl": 28, "tables": 18, "functions": 2} {
		if len(decoded[family].([]any)) != count {
			t.Fatal(family)
		}
	}
	var independent bytes.Buffer
	e := json.NewEncoder(&independent)
	e.SetEscapeHTML(false)
	if e.Encode(decoded) != nil || !bytes.Equal(independent.Bytes(), r.Bytes) {
		t.Fatal("independent encoder disagrees")
	}
	other := clean("aervium_migrator")
	for _, i := range []int{2, 3, 4, 5} {
		for lo, hi := 0, len(other.rows[i].data)-1; lo < hi; lo, hi = lo+1, hi-1 {
			other.rows[i].data[lo], other.rows[i].data[hi] = other.rows[i].data[hi], other.rows[i].data[lo]
		}
	}
	r2 := collectOK(t, other, "aervium_migrator")
	if !bytes.Equal(r.Bytes, r2.Bytes) || Compare(r.Bytes, r2.Bytes) != nil {
		t.Fatal("peer/OID-free set comparison differs")
	}
}

func TestScopePureSemanticFaults(t *testing.T) {
	faults := map[string]func(*fakeSession){
		"wrong-target":                  func(s *fakeSession) { s.rows[0].data[0][2] = false },
		"unknown-peer":                  func(s *fakeSession) { s.rows[0].data[0][0] = "postgres" },
		"unresolved-owner":              func(s *fakeSession) { s.rows[1].data[0][0] = nil },
		"wrong-owner":                   func(s *fakeSession) { s.rows[1].data[0][0] = "aervium_runtime" },
		"wrong-locale-provider":         func(s *fakeSession) { s.rows[1].data[0][2] = "x" },
		"optional-oversize-is-not-null": func(s *fakeSession) { s.rows[1].data[0][3] = false },
		"required-locale-null":          func(s *fakeSession) { s.rows[1].data[0][4] = nil },
		"odd-hex":                       func(s *fakeSession) { s.rows[1].data[0][4] = "4" },
		"uppercase-hex":                 func(s *fakeSession) { s.rows[1].data[0][4] = "4A" },
		"invalid-utf8-hex":              func(s *fakeSession) { s.rows[1].data[0][4] = "ff" },
		"hex-overflow":                  func(s *fakeSession) { s.rows[1].data[0][4] = strings.Repeat("61", 4097) },
		"wrong-number-type":             func(s *fakeSession) { s.rows[1].data[0][12] = int32(-1) },
		"wrong-null-acl-marker":         func(s *fakeSession) { s.rows[1].data[0][13] = true },
		"no-connect":                    func(s *fakeSession) { s.rows[1].data[0][15] = false },
		"temp-granted":                  func(s *fakeSession) { s.rows[1].data[0][17] = true },
		"namespace-substitution":        func(s *fakeSession) { s.rows[2].data[0][0] = "aervium_other" },
		"namespace-wrong-owner":         func(s *fakeSession) { s.rows[2].data[0][1] = "postgres" },
		"schema-create-granted":         func(s *fakeSession) { s.rows[2].data[0][6] = true },
		"missing-required-acl":          func(s *fakeSession) { s.rows[3].data = s.rows[3].data[1:] },
		"public-acl":                    func(s *fakeSession) { s.rows[3].data[0][3] = true; s.rows[3].data[0][4] = nil },
		"unresolved-grantor":            func(s *fakeSession) { s.rows[3].data[0][2] = nil },
		"grant-option":                  func(s *fakeSession) { s.rows[3].data[0][6] = true },
		"table-substitution":            func(s *fakeSession) { s.rows[4].data[0][1] = "other" },
		"wrong-table-schema":            func(s *fakeSession) { s.rows[4].data[0][0] = "aervium_identity" },
		"unexpected-view":               func(s *fakeSession) { s.rows[4].data[0][3] = "v" },
		"unlogged-table":                func(s *fakeSession) { s.rows[4].data[0][4] = "u" },
		"function-overload":             func(s *fakeSession) { s.rows[5].data[0][6] = "text" },
		"unresolved-argument":           func(s *fakeSession) { s.rows[5].data[0][5] = nil },
		"extra-argument":                func(s *fakeSession) { s.rows[5].data[0][4] = int64(4) },
		"wrong-function-owner":          func(s *fakeSession) { s.rows[5].data[0][2] = "postgres" },
		"denial-row-never-scanned":      func(s *fakeSession) { s.rows[6].data = [][]any{{true}} },
	}
	for n, f := range faults {
		t.Run(n, func(t *testing.T) {
			s := clean("aervium_runtime")
			f(s)
			r, e := Collect(context.Background(), "aervium_runtime", s)
			if e == nil || len(r.Bytes) != 0 || r.SHA256 != ([32]byte{}) || strings.Contains(e.Error(), errScopePrivate.Error()) {
				t.Fatal("fault produced artifact or leaked data", e)
			}
			if s.closes != 1 {
				t.Fatal("session not closed")
			}
			if n == "denial-row-never-scanned" && s.rows[6].scans != 0 {
				t.Fatal("denial data read")
			}
		})
	}
}

func TestScopePureCardinalityAndSameCountDuplicate(t *testing.T) {
	for _, index := range []int{1, 2, 3, 4, 5} {
		for _, mode := range []string{"missing", "extra", "duplicate"} {
			t.Run(string(rune('0'+index))+mode, func(t *testing.T) {
				s := clean("aervium_runtime")
				r := s.rows[index]
				switch mode {
				case "missing":
					r.data = r.data[1:]
				case "extra":
					r.data = append(r.data, r.data[0])
				case "duplicate":
					if len(r.data) == 1 {
						r.data = append(r.data, r.data[0])
					} else {
						r.data[0] = r.data[1]
					}
				}
				out, e := Collect(context.Background(), "aervium_runtime", s)
				if e == nil || len(out.Bytes) != 0 {
					t.Fatal("bad set accepted")
				}
				if mode == "extra" && r.scans != rowCaps[index] {
					t.Fatal("overflow row scanned")
				}
			})
		}
	}
}

func TestScopePureQueryAndCleanupFailures(t *testing.T) {
	for index := range 7 {
		for _, mode := range []string{"query-with-rows", "query-nil", "columns", "scan", "iteration", "after-close", "close"} {
			t.Run(string(rune('0'+index))+mode, func(t *testing.T) {
				s := clean("aervium_runtime")
				r := s.rows[index]
				switch mode {
				case "query-with-rows":
					s.queryErr[index] = errScopePrivate
				case "query-nil":
					s.nilRows[index] = true
					s.queryErr[index] = errScopePrivate
				case "columns":
					r.names = append(r.names, "extra")
				case "scan":
					if index == 6 {
						return
					}
					r.scanErr = errScopePrivate
				case "iteration":
					r.rowErr = errScopePrivate
				case "after-close":
					r.afterCloseErr = errScopePrivate
				case "close":
					r.closeErr = errScopePrivate
				}
				out, e := Collect(context.Background(), "aervium_runtime", s)
				if e == nil || len(out.Bytes) != 0 || strings.Contains(e.Error(), errScopePrivate.Error()) {
					t.Fatal("failure exposed artifact/input")
				}
				if s.closes != 1 || !s.nilRows[index] && r.closes != 1 {
					t.Fatal("cleanup not joined")
				}
				if mode == "close" && e != ErrCleanup {
					t.Fatal("lost cleanup uncertainty")
				}
			})
		}
	}
	s := clean("aervium_runtime")
	s.closeErr = errScopePrivate
	if out, e := Collect(context.Background(), "aervium_runtime", s); e != ErrCleanup || len(out.Bytes) != 0 {
		t.Fatal("session cleanup accepted")
	}
}

func TestScopePureOriginalDeadlineAndCancellation(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(3*time.Second))
	defer cancel()
	s := clean("aervium_runtime")
	collectOKCtx := func() {
		r, e := Collect(ctx, "aervium_runtime", s)
		if e != nil || len(r.Bytes) == 0 {
			t.Fatal(e)
		}
	}
	collectOKCtx()
	d, _ := ctx.Deadline()
	for _, work := range s.contexts {
		wd, _ := work.Deadline()
		if work != s.contexts[0] || wd != d {
			t.Fatal("deadline renewed")
		}
	}
	for _, where := range []string{"query", "rows-close", "session-close", "expired", "invalid-peer"} {
		t.Run(where, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := clean("aervium_runtime")
			peer := "aervium_runtime"
			switch where {
			case "query":
				s.queryHook = func(i int) {
					if i == 2 {
						cancel()
					}
				}
			case "rows-close":
				s.rows[5].closeHook = cancel
			case "session-close":
				s.closeHook = cancel
			case "expired":
				cancel()
			case "invalid-peer":
				peer = "postgres"
			}
			r, e := Collect(ctx, peer, s)
			if e == nil || len(r.Bytes) != 0 || s.closes != 1 {
				t.Fatal("late/invalid result escaped")
			}
			if (where == "expired" || where == "invalid-peer") && len(s.queries) != 0 {
				t.Fatal("invalid input queried")
			}
		})
	}
}

func TestScopePureComparisonAndOpaqueMetadata(t *testing.T) {
	base := collectOK(t, clean("aervium_runtime"), "aervium_runtime")
	for _, field := range []int{4, 6, 7, 8} {
		s := clean("aervium_runtime")
		s.rows[1].data[0][field] = ""
		other := collectOK(t, s, "aervium_runtime")
		if Compare(base.Bytes, other.Bytes) == nil {
			t.Fatal("locale null/empty/value drift normalized")
		}
	}
	s := clean("aervium_runtime")
	s.rows[2].data[5][2] = true
	s.rows[2].data[5][3] = nil
	other := collectOK(t, s, "aervium_runtime")
	if Compare(base.Bytes, other.Bytes) == nil {
		t.Fatal("default ACL representation erased")
	}
	for _, bad := range [][]byte{[]byte("null\n"), append(bytes.Clone(base.Bytes), ' '), bytes.Replace(base.Bytes, []byte(`"scope_contract":1`), []byte(`"scope_contract":2`), 1), bytes.Replace(base.Bytes, []byte(`"scope_contract":1`), []byte(`"scope_contract":1,"unknown":true`), 1), bytes.Replace(base.Bytes, []byte(`"owner":"postgres"`), []byte(`"owner":null`), 1)} {
		if Compare(bad, bad) == nil {
			t.Fatal("equal malformed semantic descriptors accepted")
		}
	}
}

func TestScopePureFixedQueryProfile(t *testing.T) {
	for i := range 7 {
		q, ok := QueryText(i)
		if !ok || !strings.HasSuffix(q, ";\n") || strings.Contains(q, "pg_shadow") || strings.Contains(q, "rolpassword") {
			t.Fatal("unexpected fixed SQL")
		}
	}
	for _, i := range []int{-1, 7} {
		if _, ok := QueryText(i); ok {
			t.Fatal("query selector escaped")
		}
	}
	for i, limit := range map[int]string{1: "LIMIT 2;", 2: "LIMIT 7;", 3: "LIMIT 29;", 4: "LIMIT 19;", 5: "LIMIT 3;", 6: "LIMIT 1;"} {
		q, _ := QueryText(i)
		if !strings.Contains(q, limit) {
			t.Fatal("query cardinality cap", i)
		}
	}
	if strings.Contains(s04, "relkind = 'r'") || !strings.Contains(s04, "relkind <> 'i'") {
		t.Fatal("wrong relation kinds could be filtered away")
	}
	if strings.Contains(s05, "JOIN pg_catalog.pg_type") && !strings.Contains(s05, "LEFT JOIN pg_catalog.pg_type") {
		t.Fatal("unresolved argument hidden")
	}
	for _, f := range []string{"datcollate", "datctype", "datlocale", "daticurules", "datcollversion"} {
		if !strings.Contains(s01, "octet_length(d."+f+") <= 4096") {
			t.Fatal("unbounded locale field")
		}
	}
	if !strings.Contains(s01, "AS locale_within_limit") || !strings.Contains(s06, "d.deptype = 'o'") || !strings.Contains(s06, "SELECT true AS forbidden") {
		t.Fatal("missing explicit source profile")
	}
}
