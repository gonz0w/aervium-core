// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

var errFunctionPrivate = errors.New("function-source-fault-canary")

// Pure supplied rows only: no database/pgx/worker/session process, credential,
// private cryptography, native source, filesystem fixture or aggregate runs.
type functionSession struct {
	rows       [3]*fakeRows
	queryError [3]error
	nilRows    [3]bool
	queries    int
	contexts   []context.Context
	closes     int
	queryHook  func(int)
}

func (s *functionSession) Query(ctx context.Context, q string) (Rows, error) {
	i := s.queries
	if i >= 3 || i > 0 && s.rows[i-1].closes != 1 {
		return nil, errFunctionPrivate
	}
	want, _ := functionQueryText(i)
	if q != want {
		return nil, errFunctionPrivate
	}
	s.queries++
	s.contexts = append(s.contexts, ctx)
	if s.queryHook != nil {
		s.queryHook(i)
	}
	if s.nilRows[i] {
		return nil, s.queryError[i]
	}
	return s.rows[i], s.queryError[i]
}
func (s *functionSession) Close() error { s.closes++; return errFunctionPrivate }
func functionPureMetadata(n string) map[string]any {
	count := int64(3)
	body := reserveBody
	if n == "advance_time" {
		count = 4
		body = advanceBody
	}
	r := map[string]any{"schema": "aervium_bookkeeping", "name": n, "owner": "aervium_bookkeeping_executor", "language": "sql", "kind": "f", "volatility": "v", "parallel": "u", "cost": "100", "rows": "1000", "input_count": count, "input_dimensions": int64(1), "input_lower": int64(0), "input_length": count, "result_schema": "pg_catalog", "result_name": "record", "default_count": int64(0), "variadic_schema": nil, "variadic_name": nil, "support_schema": nil, "support_name": nil, "body_hex": hex.EncodeToString([]byte(body)), "config_dimensions": int64(1), "config_lower": int64(1), "config_length": int64(1), "config0": "search_path=pg_catalog, pg_temp"}
	for _, key := range strings.Fields("security_definer strict returns_set variadic_absent support_absent transforms_absent defaults_absent parsed_body_absent binary_absent body_within_limit runtime_execute migrator_execute") {
		r[key] = true
	}
	for _, key := range strings.Fields("leakproof acl_default acl_empty runtime_grant migrator_grant") {
		r[key] = false
	}
	for _, prefix := range []string{"all_", "modes_", "names_"} {
		r[prefix+"dimensions"] = int64(1)
		r[prefix+"lower"] = int64(1)
		r[prefix+"length"] = count + 4
	}
	return r
}
func functionPureRow(columns []string, r map[string]any) []any {
	out := make([]any, len(columns))
	for i, k := range columns {
		out[i] = r[k]
	}
	return out
}
func functionPureFixture() *functionSession {
	s := &functionSession{}
	for i := range s.rows {
		s.rows[i] = &fakeRows{names: append([]string(nil), functionColumns[i]...)}
	}
	for _, name := range []string{"reserve_attempt", "advance_time"} {
		s.rows[0].data = append(s.rows[0].data, functionPureRow(s.rows[0].names, functionPureMetadata(name)))
		types := strings.Fields("bytea bytea bytea bytea bytea bytea int4")
		names := []string{"", "", "", "environment_id", "account_id", "wrapping_key_id", "ordinal"}
		count := 3
		if name == "advance_time" {
			types = strings.Fields("bytea bytea int8 int4 bytea bytea int8 int4")
			names = []string{"", "", "", "", "environment_id", "account_id", "utc_seconds", "nanoseconds"}
			count = 4
		}
		for i, typ := range types {
			mode := "i"
			var inputSchema, inputName any = "pg_catalog", typ
			if i >= count {
				mode = "t"
				inputSchema = nil
				inputName = nil
			}
			s.rows[1].data = append(s.rows[1].data, []any{"aervium_bookkeeping", name, int64(i + 1), "pg_catalog", typ, mode, names[i], inputSchema, inputName})
		}
		for _, role := range []string{"aervium_runtime", "aervium_migrator", "aervium_bookkeeping_executor"} {
			s.rows[2].data = append(s.rows[2].data, []any{"aervium_bookkeeping", name, "aervium_bookkeeping_executor", false, role, "EXECUTE", false})
		}
	}
	return s
}
func functionPureContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	return ctx, cancel
}
func TestFunctionPureExactRecordsAndOriginalContext(t *testing.T) {
	ctx, _ := functionPureContext(t)
	s := functionPureFixture()
	records, e := collectFunctionRecords(ctx, s)
	if e != nil || len(records) != 2 || s.closes != 0 {
		t.Fatal("complete rows/session ownership")
	}
	if functionName(records[0], "name") != "advance_time" || functionName(records[1], "name") != "reserve_attempt" {
		t.Fatal("deterministic symbolic order")
	}
	for i, r := range records {
		if !functionRecordValid(r) {
			t.Fatal("invalid complete record")
		}
		if s.rows[i].closes != 1 {
			t.Fatal("row close")
		}
	}
	if s.rows[2].closes != 1 {
		t.Fatal("ACL close")
	}
	for _, original := range s.contexts {
		if original != ctx {
			t.Fatal("renewed/replaced original context")
		}
	}
}
func TestFunctionPureEveryMetadataFieldDrift(t *testing.T) {
	for _, key := range functionColumns[0] {
		t.Run(key, func(t *testing.T) {
			ctx, _ := functionPureContext(t)
			s := functionPureFixture()
			for i, name := range s.rows[0].names {
				if name != key {
					continue
				}
				v := s.rows[0].data[0][i]
				switch x := v.(type) {
				case bool:
					s.rows[0].data[0][i] = !x
				case int64:
					s.rows[0].data[0][i] = x + 1
				case string:
					s.rows[0].data[0][i] = x + "changed"
				default:
					s.rows[0].data[0][i] = "not-null"
				}
			}
			if r, e := collectFunctionRecords(ctx, s); e == nil || r != nil || s.rows[0].closes != 1 || s.closes != 0 {
				t.Fatal("metadata drift/cleanup")
			}
		})
	}
}
func TestFunctionPureArgumentsAndACLDrift(t *testing.T) {
	for _, mode := range []string{"argumentType", "argumentMode", "argumentName", "inputType", "duplicateOrdinal", "missingArgument", "extraArgument", "foreignFunction", "publicACL", "grantOption", "foreignGrantor", "duplicateGrantee", "missingACL", "extraACL"} {
		t.Run(mode, func(t *testing.T) {
			ctx, _ := functionPureContext(t)
			s := functionPureFixture()
			switch mode {
			case "argumentType":
				s.rows[1].data[0][4] = "text"
			case "argumentMode":
				s.rows[1].data[0][5] = "b"
			case "argumentName":
				s.rows[1].data[0][6] = "named_input"
			case "inputType":
				s.rows[1].data[0][8] = nil
			case "duplicateOrdinal":
				s.rows[1].data[1] = append([]any(nil), s.rows[1].data[0]...)
			case "missingArgument":
				s.rows[1].data = s.rows[1].data[1:]
			case "extraArgument":
				s.rows[1].data = append(s.rows[1].data, s.rows[1].data[0])
			case "foreignFunction":
				s.rows[1].data[0][1] = "evil"
			case "publicACL":
				s.rows[2].data[0][3] = true
				s.rows[2].data[0][4] = nil
			case "grantOption":
				s.rows[2].data[0][6] = true
			case "foreignGrantor":
				s.rows[2].data[0][2] = "postgres"
			case "duplicateGrantee":
				s.rows[2].data[1] = append([]any(nil), s.rows[2].data[0]...)
			case "missingACL":
				s.rows[2].data = s.rows[2].data[1:]
			case "extraACL":
				s.rows[2].data = append(s.rows[2].data, s.rows[2].data[0])
			}
			if r, e := collectFunctionRecords(ctx, s); e == nil || r != nil || s.closes != 0 {
				t.Fatal("argument/ACL drift or session closed")
			}
			for i := 0; i < s.queries; i++ {
				if s.rows[i].closes != 1 {
					t.Fatal("leaked rows")
				}
			}
		})
	}
}
func TestFunctionPureFailuresCancellationAndCleanup(t *testing.T) {
	for _, mode := range []string{"queryWithRows", "nilRows", "columns", "scan", "rowsErr", "rowsAfterCloseErr", "close", "cancelQuery", "cancelClose", "extraFunction", "missingFunction", "duplicateFunction"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := functionPureContext(t)
			s := functionPureFixture()
			switch mode {
			case "queryWithRows":
				s.queryError[0] = errFunctionPrivate
			case "nilRows":
				s.nilRows[0] = true
			case "columns":
				s.rows[0].names = []string{"bad"}
			case "scan":
				s.rows[0].scanErr = errFunctionPrivate
			case "rowsErr":
				s.rows[0].rowErr = errFunctionPrivate
			case "rowsAfterCloseErr":
				s.rows[0].afterCloseErr = errFunctionPrivate
			case "close":
				s.rows[0].closeErr = errFunctionPrivate
			case "cancelQuery":
				s.queryHook = func(int) { cancel() }
			case "cancelClose":
				s.rows[0].closeHook = cancel
			case "extraFunction":
				s.rows[0].data = append(s.rows[0].data, s.rows[0].data[0])
			case "missingFunction":
				s.rows[0].data = s.rows[0].data[:1]
			case "duplicateFunction":
				s.rows[0].data[1] = append([]any(nil), s.rows[0].data[0]...)
			}
			r, e := collectFunctionRecords(ctx, s)
			if e == nil || r != nil || s.closes != 0 {
				t.Fatal("fault published/closed original session")
			}
			if mode == "close" && !errors.Is(e, ErrCleanup) {
				t.Fatal("cleanup class lost")
			}
			for i := 0; i < s.queries; i++ {
				if !s.nilRows[i] && s.rows[i].closes != 1 {
					t.Fatal("rows not closed")
				}
			}
			if mode == "extraFunction" && s.rows[0].scans != 2 {
				t.Fatal("overflow row scanned")
			}
		})
	}
}
func TestFunctionPureFixedSQLAndBodyExactness(t *testing.T) {
	for i := 0; i < 3; i++ {
		q, ok := functionQueryText(i)
		if !ok || !strings.Contains(q, "FROM pg_catalog.pg_proc") || !strings.Contains(q, "LIMIT ") || !strings.Contains(q, "aervium_storage_owner") || strings.Contains(q, "pg_authid") || strings.Contains(q, "pg_get_functiondef") {
			t.Fatal("unbounded/private/dynamic projection")
		}
	}
	if _, ok := functionQueryText(3); ok {
		t.Fatal("extra query")
	}
	ctx, _ := functionPureContext(t)
	s := functionPureFixture()
	r, e := collectFunctionRecords(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	r[0]["configuration"] = []any{"search_path=pg_temp, pg_catalog"}
	if functionRecordValid(r[0]) {
		t.Fatal("config order drift")
	}
	if !strings.HasPrefix(reserveBody, "\n    UPDATE aervium_bookkeeping.encryption_attempt AS a\n") || !strings.HasSuffix(advanceBody, "w.nanoseconds;\n") {
		t.Fatal("lost literal body framing")
	}
}

func TestFunctionPureDetachedOptionalKeyCannotDisappear(t *testing.T) {
	ctx, _ := functionPureContext(t)
	s := functionPureFixture()
	records, e := collectFunctionRecords(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	arg := records[0]["arguments"].([]any)[4].(map[string]any)
	delete(arg, "input_schema")
	arg["unknown"] = nil
	if functionRecordValid(records[0]) {
		t.Fatal("missing typed NULL hidden by extra key")
	}
}

func TestFunctionPureArbitraryDeliveryOrderAndRevocation(t *testing.T) {
	ctx, _ := functionPureContext(t)
	a, e := collectFunctionRecords(ctx, functionPureFixture())
	if e != nil {
		t.Fatal(e)
	}
	s := functionPureFixture()
	for _, rows := range s.rows {
		for i, j := 0, len(rows.data)-1; i < j; i, j = i+1, j-1 {
			rows.data[i], rows.data[j] = rows.data[j], rows.data[i]
		}
	}
	b, e := collectFunctionRecords(ctx, s)
	if e != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("physical query order changed symbolic function records")
	}
	revoked, cancel := functionPureContext(t)
	cancel()
	s = functionPureFixture()
	if r, e := collectFunctionRecords(revoked, s); e == nil || r != nil || s.queries != 0 || s.closes != 0 {
		t.Fatal("revoked helper performed work or stole session cleanup")
	}
}

func TestFunctionPureUTF8ProjectionHasIndependentConvertedBound(t *testing.T) {
	q, _ := functionQueryText(0)
	if strings.Count(q, "pg_catalog.octet_length(pg_catalog.convert_to(p.prosrc, 'UTF8')) <= 4096") != 2 || !strings.Contains(q, "ELSE false END AS body_within_limit") || !strings.Contains(q, "ELSE NULL END AS body_hex") {
		t.Fatal("raw and converted UTF8 bounds diverged")
	}
	// Public input illustrates expansion only; no SQL, server or native adapter.
	if len(strings.Repeat("é", 4096)) != 8192 {
		t.Fatal("UTF8 byte-count oracle")
	}
}
