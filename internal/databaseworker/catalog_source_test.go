// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"github.com/gonz0w/aervium-core/internal/servicephase"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// All rows below are the checked-in INVENTED PUBLIC metadata fixture. The fake
// implements the same private methods as the actual transactionDatabase link;
// no driver constructor, SQL, socket, credentials, child or crypto is executed.
type catalogSourceFixture struct {
	Notice     string          `json:"notice"`
	Descriptor json.RawMessage `json:"descriptor"`
	Rows       [][][]any       `json:"rows"`
}

func catalogPublicFixture(t *testing.T) catalogSourceFixture {
	t.Helper()
	b, e := os.ReadFile("testdata/catalog-invented-public.json")
	if e != nil {
		t.Fatal("public source fixture")
	}
	if len(b) > 8*1024*1024 {
		t.Fatal("source fixture bound")
	}
	var f catalogSourceFixture
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&f) != nil || f.Notice != "INVENTED PUBLIC SOURCE METADATA; NOT A NATIVE PROFILE OR AUTHORITY" {
		t.Fatal("source fixture notice")
	}
	var canonical bytes.Buffer
	if json.Compact(&canonical, f.Descriptor) != nil {
		t.Fatal("public descriptor syntax")
	}
	f.Descriptor = append(canonical.Bytes(), '\n')
	if catalogscope.ValidateFull(f.Descriptor) != nil {
		t.Fatal("invented descriptor no longer matches source; regenerate explicitly")
	}
	for _, rows := range f.Rows {
		for _, row := range rows {
			for i, v := range row {
				if n, ok := v.(json.Number); ok {
					value, e := n.Int64()
					if e != nil {
						t.Fatal("source scalar")
					}
					row[i] = value
				}
			}
		}
	}
	return f
}

type catalogIntercept struct {
	fixture               catalogSourceFixture
	queries               []string
	contexts              []context.Context
	index                 int
	status                byte
	replace, failRollback bool
	hook                  func(string)
	drift                 bool
}

func (f *catalogIntercept) catalogLive(ctx context.Context) bool {
	return ctx != nil && ctx.Err() == nil
}
func (f *catalogIntercept) catalogComplete() bool { return true }
func (f *catalogIntercept) catalogStatus() byte   { return f.status }
func (f *catalogIntercept) record(ctx context.Context, sql string) {
	f.queries = append(f.queries, sql)
	f.contexts = append(f.contexts, ctx)
	if f.hook != nil {
		f.hook(sql)
	}
}
func (f *catalogIntercept) catalogExec(ctx context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	f.record(ctx, sql)
	if ctx.Err() != nil {
		return pgconn.CommandTag{}, ErrAdmission
	}
	switch sql {
	case catalogBeginSQL:
		if f.status != 'I' {
			return pgconn.CommandTag{}, ErrAdmission
		}
		f.status = 'T'
		return pgconn.NewCommandTag("BEGIN"), nil
	case catalogLockSQL:
		if f.status != 'T' {
			return pgconn.CommandTag{}, ErrAdmission
		}
		return pgconn.NewCommandTag("LOCK TABLE"), nil
	case catalogRollbackSQL:
		if f.failRollback {
			return pgconn.CommandTag{}, ErrCleanup
		}
		f.status = 'I'
		return pgconn.NewCommandTag("ROLLBACK"), nil
	}
	return pgconn.CommandTag{}, ErrAdmission
}
func (f *catalogIntercept) catalogQuery(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	f.record(ctx, sql)
	if ctx.Err() != nil {
		return nil, ErrAdmission
	}
	if sql == catalogDiscoverySQL {
		p, _ := catalogStatement(sql, f.status)
		values := [][]any{}
		for i, r := range f.fixture.Rows[4] {
			id := int64(100 + i)
			if f.replace && f.status == 'T' && i == 0 {
				id += 10000
			}
			values = append(values, []any{r[0], r[1], id, id + 1000, id + 2000, int64(0)})
		}
		return interceptedCatalogRows(p, values), nil
	}
	q, ok := catalogscope.FullQuerySpec(f.index, true)
	if !ok || sql != q.SQL || f.status != 'T' {
		return nil, ErrAdmission
	}
	if f.index == 0 && (len(args) != 2 || args[1] != "aervium_lab") {
		return nil, ErrAdmission
	}
	data := f.fixture.Rows[f.index]
	if f.drift && f.index == len(f.fixture.Rows)-1 {
		data = [][]any{{true}}
	}
	f.index++
	p, _ := catalogStatement(sql, 'T')
	return interceptedCatalogRows(p, data), nil
}

type interceptedRows struct {
	fields []pgconn.FieldDescription
	data   [][][]byte
	at     int
	closed bool
}

func interceptedCatalogRows(p transactionProjection, data [][]any) *interceptedRows {
	r := &interceptedRows{at: -1}
	for _, c := range p.columns {
		r.fields = append(r.fields, pgconn.FieldDescription{Name: c.name, DataTypeOID: c.oid, Format: 0})
	}
	for _, row := range data {
		raw := make([][]byte, len(row))
		for i, v := range row {
			switch value := v.(type) {
			case nil:
			case string:
				raw[i] = []byte(value)
			case bool:
				if value {
					raw[i] = []byte{'t'}
				} else {
					raw[i] = []byte{'f'}
				}
			case int64:
				raw[i] = []byte(strconv.FormatInt(value, 10))
			default:
				panic("non-public-scalar fixture")
			}
		}
		r.data = append(r.data, raw)
	}
	return r
}
func (r *interceptedRows) Close()     { r.closed = true }
func (r *interceptedRows) Err() error { return nil }
func (r *interceptedRows) CommandTag() pgconn.CommandTag {
	return pgconn.NewCommandTag("SELECT " + strconv.Itoa(len(r.data)))
}
func (r *interceptedRows) FieldDescriptions() []pgconn.FieldDescription { return r.fields }
func (r *interceptedRows) Next() bool {
	if r.closed {
		return false
	}
	r.at++
	return r.at < len(r.data)
}
func (r *interceptedRows) Scan(...any) error      { return ErrAdmission }
func (r *interceptedRows) Values() ([]any, error) { return nil, ErrAdmission }
func (r *interceptedRows) RawValues() [][]byte {
	if r.at < 0 || r.at >= len(r.data) {
		return nil
	}
	return r.data[r.at]
}
func (r *interceptedRows) Conn() *pgx.Conn { return nil }

func catalogInterceptOwner(t *testing.T) (*databaseCatalog, *catalogIntercept, context.Context, context.CancelFunc) {
	t.Helper()
	fixture := catalogPublicFixture(t)
	owner, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	d, _ := owner.Deadline()
	p := &pgxDatabase{plan: backendFixture(t), lifetime: owner, deadline: d, locked: true}
	link := &catalogIntercept{fixture: fixture, status: 'I'}
	c := &databaseCatalog{guard: p, connection: link, expected: fixture.Descriptor}
	p.catalog = c
	return c, link, owner, cancel
}

func TestCatalogInstalledPureAttributeProjectionRefusal(t *testing.T) {
	// Use the invented rows and a detached spec. Never submit a changed query.
	q, ok := catalogscope.FullQuerySpec(11, true)
	if !ok || len(q.Columns) != 26 || q.Columns[19].Name != "no_options" {
		t.Fatal("revisit the C01 projection")
	}
	projection, ok := catalogStatement(q.SQL, 'T')
	rows := catalogPublicFixture(t).Rows[11]
	if !ok || len(rows) != 156 {
		t.Fatal("C01 fixture shape")
	}
	q.Columns = append([]catalogscope.ColumnSpec(nil), q.Columns...)
	q.Columns[19] = catalogscope.ColumnSpec{Name: "version_option", OID: 25, MaxBytes: 30}
	for _, tc := range []struct {
		value    []byte
		nullable bool
		refuse   bool
	}{
		{nil, false, true},
		{nil, true, false},
		{[]byte("pg_attver=100000000000000000000"), false, true},
		{[]byte("pg_attver=18446744073709551615"), false, false},
		// Text scanning preserves this overflow. The semantic check must reject it.
		{[]byte("pg_attver=18446744073709551616"), false, false},
	} {
		q.Columns[19].Nullable = tc.nullable
		raw := interceptedCatalogRows(projection, rows)
		reader := catalogRows{rows: raw, spec: q}
		for i, cells := range raw.data {
			cells[19] = tc.value
			if !raw.Next() {
				t.Fatalf("missing fixture row %d", i)
			}
			var values, dest [26]any
			for k := range dest {
				values[k] = "untouched"
				dest[k] = &values[k]
			}
			err := reader.Scan(dest[:]...)
			if tc.refuse {
				if err != ErrAdmission {
					t.Fatalf("expected refusal at row %d", i)
				}
				for k, v := range values {
					if v != "untouched" {
						t.Fatalf("partial assignment at row %d field %d", i, k)
					}
				}
				continue
			}
			var want any
			if tc.value != nil {
				want = string(tc.value)
			}
			if err != nil || values[19] != want {
				t.Fatalf("unexpected conversion at row %d", i)
			}
		}
	}
}

func TestCatalogInstalledPureSameSessionLockSnapshotAndFreshUse(t *testing.T) {
	// Both full comparisons share one lease. Charge the first observation
	// 4.5 seconds regardless of CPU contention or race instrumentation.
	synctest.Test(t, func(t *testing.T) {
		checkCatalogSameSession(t, 4500*time.Millisecond)
	})
}

func checkCatalogSameSession(t *testing.T, elapsed time.Duration) {
	t.Helper()
	c, link, ctx, cancel := catalogInterceptOwner(t)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if c.begin(ctx) != nil || !c.active || link.status != 'T' || len(c.objects) != 18 {
		t.Fatal("initial protected observation")
	}
	if len(link.queries) != 40 || link.queries[0] != catalogDiscoverySQL || link.queries[1] != catalogBeginSQL || link.queries[2] != catalogLockSQL || link.queries[3] != catalogDiscoverySQL {
		t.Fatal("discovery/lock/snapshot order")
	}
	if !c.deadline.Equal(deadline) {
		t.Fatal("initial snapshot changed the owner's deadline")
	}
	if elapsed > 0 {
		synctest.Sleep(elapsed)
		if remaining := time.Until(deadline); remaining != 5*time.Second-elapsed {
			t.Fatalf("unexpected remaining lease %v", remaining)
		}
	}
	fresh := &catalogIntercept{fixture: link.fixture, status: 'I'}
	if err := c.preuseOn(ctx, fresh); err != nil {
		t.Fatalf("fresh snapshot failed after %d statements: %v (owner %v)", len(fresh.queries), err, ctx.Err())
	}
	if len(fresh.queries) != 39 || fresh.queries[0] != catalogBeginSQL || fresh.queries[1] != catalogDiscoverySQL || fresh.queries[len(fresh.queries)-1] != catalogRollbackSQL {
		t.Fatal("fresh snapshot query order")
	}
	if fresh.status != 'I' || link.status != 'T' || !c.deadline.Equal(deadline) {
		t.Fatal("fresh rollback or original lock lease")
	}
	for i, work := range fresh.contexts {
		if d, ok := work.Deadline(); !ok || !d.Equal(deadline) {
			t.Fatalf("fresh statement %d lost the original deadline", i)
		}
	}
	if c.finish(ctx) != nil || c.active || link.status != 'I' || link.queries[len(link.queries)-1] != catalogRollbackSQL {
		t.Fatal("original transaction not positively finished")
	}
	if databaseStateCatalogAdmitted() || DurableActivationAvailable() || compiledCatalogExpected() != nil {
		t.Fatal("source fixture became installed authority")
	}
}

func TestCatalogInstalledPureLeaseExpiresDuringFreshRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, link, ctx, cancel := catalogInterceptOwner(t)
		defer cancel()
		if c.begin(ctx) != nil {
			t.Fatal("initial protected observation")
		}
		deadline, _ := ctx.Deadline()
		fresh := &catalogIntercept{fixture: link.fixture, status: 'I'}
		fresh.hook = func(sql string) {
			if sql == catalogRollbackSQL {
				synctest.Sleep(time.Until(deadline))
			}
		}
		err := c.preuseOn(ctx, fresh)
		if ctx.Err() != context.DeadlineExceeded || len(fresh.queries) != 39 || fresh.status != 'T' {
			t.Fatal("did not reach lease expiry during fresh rollback")
		}
		if err == nil || !c.failed || !c.uncertain || !c.guard.failed || c.finish(ctx) == nil {
			t.Fatal("expired rollback supplied positive cleanup")
		}
	})
}

func TestCatalogInstalledPureReplacementDriftAndUncertainCleanup(t *testing.T) {
	t.Run("replacement", func(t *testing.T) {
		c, link, ctx, cancel := catalogInterceptOwner(t)
		defer cancel()
		link.replace = true
		if c.begin(ctx) == nil || !c.uncertain || !c.guard.failed || len(link.queries) != 4 {
			t.Fatal("same-count replacement accepted")
		}
		if c.finish(ctx) == nil {
			t.Fatal("failed attempt supplied positive cleanup")
		}
	})
	for _, fault := range []string{"drift", "rollback", "snapshot", "expired"} {
		t.Run(fault, func(t *testing.T) {
			// Keep the five-second lease independent of fixture decoding
			// and race instrumentation, as in the same-session control.
			synctest.Test(t, func(t *testing.T) {
				c, link, ctx, cancel := catalogInterceptOwner(t)
				defer cancel()
				if c.begin(ctx) != nil || !c.active || !c.live(ctx) {
					t.Fatal("initial snapshot did not establish a live lease")
				}
				fresh := &catalogIntercept{fixture: link.fixture, status: 'I'}
				switch fault {
				case "drift":
					fresh.drift = true
				case "rollback":
					fresh.failRollback = true
				case "snapshot":
					link.status = 'I'
				case "expired":
					// Only the snapshot expires. The caller remains live.
					c.deadline = time.Now()
				}
				if c.preuseOn(ctx, fresh) == nil || !c.failed || !c.uncertain || !c.guard.failed {
					t.Fatal("uncertain protected use admitted")
				}
				if ctx.Err() != nil {
					t.Fatal("caller expired before the injected fault")
				}
				before := len(fresh.queries)
				switch fault {
				case "snapshot", "expired":
					if before != 0 {
						t.Fatal("invalid original snapshot reached the fresh connection")
					}
				case "drift":
					if fresh.index != len(fresh.fixture.Rows) {
						t.Fatal("did not reach the changed final result")
					}
				case "rollback":
					if before != 39 || fresh.queries[before-1] != catalogRollbackSQL || fresh.status != 'T' {
						t.Fatal("did not reach failed rollback")
					}
				}
				if c.preuseOn(ctx, fresh) == nil || len(fresh.queries) != before {
					t.Fatal("failed attempt retried")
				}
			})
		})
	}
	// Null expected profile refuses before the first database callback.
	c, link, ctx, cancel := catalogInterceptOwner(t)
	defer cancel()
	c.expected = nil
	if c.begin(ctx) == nil || len(link.queries) != 0 {
		t.Fatal("observed values supplied expected authority")
	}
}

func TestCatalogInstalledPureProfilesFenceBeforeDriverDecode(t *testing.T) {
	for _, ms := range []int64{1, 999, 1000, 5000} {
		statements, ok := catalogTimeoutRefreshStatements(true, ms)
		if !ok || len(statements) != 2 {
			t.Fatal("pre-snapshot utility refresh")
		}
		for _, sql := range statements {
			if strings.Contains(sql, "SELECT") || !catalogTimeoutUtility(sql) {
				t.Fatal("SELECT froze snapshot before locks")
			}
			if p, ok := catalogStatement(sql, 'T'); !ok || p.tag != "SET" || p.status != 'T' {
				t.Fatal("utility response profile")
			}
		}
	}
	for _, ms := range []int64{-1, 0, 5001} {
		if _, ok := catalogTimeoutRefreshStatements(true, ms); ok {
			t.Fatal("utility budget override")
		}
	}
	for _, sql := range []string{"SET LOCAL lock_timeout = '01ms';", "SET LOCAL lock_timeout = '1ms'; DROP TABLE test;", "SET LOCAL other = '1ms';"} {
		if catalogTimeoutUtility(sql) {
			t.Fatal("noncompiled utility accepted")
		}
	}
	for i := 0; ; i++ {
		q, ok := catalogscope.FullQuerySpec(i, true)
		if !ok {
			break
		}
		p, found := catalogStatement(q.SQL, 'T')
		if !found || !p.valid() || p.rows != q.MaxRows || len(p.columns) != len(q.Columns) {
			t.Fatalf("compiled response envelope %d", i)
		}
	}
	for _, sql := range []string{catalogDiscoverySQL, catalogBeginSQL, catalogLockSQL, catalogRollbackSQL, catalogTimeoutSQL, databaseHeldSQL} {
		if p, ok := catalogStatement(sql, 'I'); !ok || !p.valid() {
			t.Fatal("fixed control profile")
		}
	}
	if _, ok := catalogStatement("LOCK TABLE other_table IN ACCESS EXCLUSIVE MODE;", 'T'); ok {
		t.Fatal("dynamic lock SQL")
	}
	q, _ := catalogscope.FullQuerySpec(7, true)
	p, _ := catalogStatement(q.SQL, 'T')
	r := &transactionFrames{source: bytes.NewReader([]byte{'D', 255, 255, 255, 255}), auth: true, key: true, done: true}
	if !r.prepare(p) {
		t.Fatal("full function envelope")
	}
	if n, e := r.Read(make([]byte, 1)); n != 0 || e != ErrAdmission {
		t.Fatal("unbounded frame reached driver")
	}
	if strings.Contains(catalogTimeoutSQL, "= $1::text") || strings.Count(catalogTimeoutSQL, "INTERVAL '1 millisecond'") != 2 {
		t.Fatal("normalized GUC units compared as raw strings")
	}
	// A complete SELECT51-column profile fits the existing prefetch fence; its
	// hostile nested field count still rejects before exposing a declared cell.
	if len(p.columns) != 51 || r.accept('T', []byte{255, 255}) {
		t.Fatal("hostile function column count")
	}

}

func TestCatalogInstalledPureEpochResetPrecedesCollection(t *testing.T) {
	c, link, _, cancel := catalogInterceptOwner(t)
	defer cancel()
	phase, e := servicephase.New(context.Background(), time.Now().Add(30*time.Second))
	if e != nil {
		t.Fatal("phase")
	}
	defer phase.Fail()
	if phase.Promote() != nil || phase.BeginEpoch(1, time.Now().Add(5*time.Second)) != nil {
		t.Fatal("epoch")
	}
	p := c.guard
	p.plan.service = true
	p.lifetime = phase
	wire := &transactionFrames{auth: true, key: true, done: true}
	transport := &databaseTransport{raw: &backendFakeConn{}, phase: phase, transaction: true, frames: wire, rx: 17, tx: 19}
	p.transport = transport
	observed := false
	link.hook = func(sql string) {
		if sql == catalogDiscoverySQL && !observed {
			if transport.rx != 0 || transport.tx != 0 {
				t.Fatal("catalog charged before reset")
			}
			observed = true
			transport.rx, transport.tx = 23, 29
		}
	}
	if p.prepareServiceConnections(phase, ServiceCommand{Action: BeginServiceEpoch, Epoch: 1}, []*pgxDatabase{p}) != nil || !observed || transport.rx != 23 || transport.tx != 29 {
		t.Fatal("collection budget erased after queries")
	}
	if c.finish(phase) != nil {
		t.Fatal("finish")
	}
}

func (r *interceptedRows) TypeMap() *pgtype.Map { return nil }
