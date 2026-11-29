// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type fakeSession struct {
	t         *testing.T
	binding   Binding
	key       KeyLifetime
	at        UTC
	bootstrap string
	rows      map[string][][][]byte
	state     byte
	dead      bool
	calls     []string
	tag       map[string]string
	errors    map[string]error
	hook      func(string)
}

func (f *fakeSession) closed() bool { return f.dead }
func (f *fakeSession) status() byte { return f.state }

var placeholders = regexp.MustCompile(`\$([0-9]+)`)

func (f *fakeSession) arguments(sql string, args []any) {
	f.t.Helper()
	seen := map[int]bool{}
	max := 0
	for _, m := range placeholders.FindAllStringSubmatch(sql, -1) {
		n, _ := strconv.Atoi(m[1])
		seen[n] = true
		if n > max {
			max = n
		}
	}
	if len(args) != max || len(seen) != max {
		f.t.Fatalf("fixed statement placeholder/argument mismatch (%d/%d)", max, len(args))
	}
	var want []any
	switch sql {
	case insertAnchor, qHistoryFloor.sql:
		want = []any{f.binding.Environment[:], f.binding.Account[:]}
	case insertWatermark, qAdvance.sql:
		want = []any{f.binding.Environment[:], f.binding.Account[:], f.at.Seconds, f.at.Nanoseconds}
	case insertLifetime:
		want = []any{f.binding.Environment[:], f.binding.Account[:], f.key.ID[:], int32(f.key.Slot)}
	case insertAttempt, qReserve.sql:
		want = []any{f.binding.Environment[:], f.binding.Account[:], f.key.ID[:]}
	case qBootstrap.sql:
		want = []any{f.bootstrap}
	}
	if len(args) != len(want) {
		f.t.Fatal("fixed statement argument inventory incomplete")
	}
	for i, v := range want {
		switch w := v.(type) {
		case []byte:
			b, ok := args[i].([]byte)
			if !ok || !bytes.Equal(b, w) {
				f.t.Fatal("exact binary context was not bound")
			}
		case int64:
			n, ok := args[i].(int64)
			if !ok || n != w {
				f.t.Fatal("seconds narrowed or changed")
			}
		case int32:
			n, ok := args[i].(int32)
			if !ok || n != w {
				f.t.Fatal("integer bound type changed")
			}
		case string:
			s, ok := args[i].(string)
			if !ok || s != w {
				f.t.Fatal("bootstrap binding changed")
			}
		}
	}
}
func (f *fakeSession) exec(ctx context.Context, sql string, args ...any) (string, error) {
	f.arguments(sql, args)
	f.calls = append(f.calls, sql)
	tag := ""
	switch {
	case sql == beginSQL:
		f.state = 'T'
		tag = "BEGIN"
	case sql == "COMMIT":
		f.state = 'I'
		tag = "COMMIT"
	case sql == "ROLLBACK":
		f.state = 'I'
		tag = "ROLLBACK"
	case strings.HasPrefix(sql, "SET LOCAL "):
		tag = "SET"
	case strings.HasPrefix(sql, "INSERT INTO "):
		tag = "INSERT 0 1"
	default:
		f.t.Fatal("unexpected executable SQL")
	}
	if override, ok := f.tag[sql]; ok {
		tag = override
	}
	if f.hook != nil {
		f.hook(sql)
	}
	return tag, f.errors[sql]
}
func (f *fakeSession) query(ctx context.Context, q querySpec, args ...any) ([][][]byte, error) {
	f.arguments(q.sql, args)
	f.calls = append(f.calls, q.sql)
	rows, ok := f.rows[q.sql]
	if !ok {
		f.t.Fatal("unexpected fixed query")
	}
	if f.hook != nil {
		f.hook(q.sql)
	}
	return rows, f.errors[q.sql]
}

func pureRow(values ...string) [][]byte {
	row := make([][]byte, len(values))
	for i, v := range values {
		row[i] = []byte(v)
	}
	return row
}
func pureFixture(t *testing.T, installer bool) (*Control, *fakeSession, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	b := Binding{Environment: [16]byte{1}, Account: [12]byte{'0', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0'}}
	k := KeyLifetime{ID: [16]byte{2}, Slot: 1}
	at := UTC{Seconds: 253402300799, Nanoseconds: 999999999}
	f := &fakeSession{t: t, binding: b, key: k, at: at, state: 'I', rows: make(map[string][][][]byte), tag: make(map[string]string), errors: make(map[string]error)}
	var raw [11]byte
	binary.BigEndian.PutUint64(raw[:8], math.MaxUint64)
	f.bootstrap = "AIDA" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])[:17]
	role := "aervium_runtime"
	if installer {
		role = "postgres"
	}
	f.rows[qSession.sql] = [][][]byte{pureRow(role, role, "on", "on", "on", "t", "hex")}
	manifest := make([][]byte, 16)
	for i := 0; i < 15; i++ {
		manifest[i] = []byte("1")
	}
	manifest[15] = []byte(`\x3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8`)
	f.rows[qManifest.sql] = [][][]byte{manifest}
	empty := make([][]byte, 17)
	for i := range empty {
		empty[i] = []byte("f")
	}
	f.rows[qEmpty.sql] = [][][]byte{empty}
	env, account, key := string(byteaText(b.Environment[:])), string(byteaText(b.Account[:])), string(byteaText(k.ID[:]))
	sec, nano := strconv.FormatInt(at.Seconds, 10), strconv.FormatInt(int64(at.Nanoseconds), 10)
	f.rows[qRegistration.sql] = [][][]byte{pureRow(env, account, key, "1", "0", sec, nano)}
	f.rows[qAdvance.sql] = [][][]byte{pureRow(env, account, sec, nano)}
	f.rows[qReserve.sql] = [][][]byte{pureRow(env, account, key, "16777216")}
	f.rows[qAnchor.sql] = [][][]byte{pureRow(env, account, "1")}
	floor := `\xffffffffffffffff`
	f.rows[qAccount.sql] = [][][]byte{pureRow(env, account, f.bootstrap, "1", key, floor)}
	f.rows[qBootstrap.sql] = [][][]byte{pureRow(env, account, f.bootstrap, "1", floor)}
	f.rows[qHistoryFloor.sql] = [][][]byte{pureRow("1", "1", "t", floor)}
	f.rows[qLifetimes.sql] = [][][]byte{pureRow(env, account, key, "1", "16777216")}
	f.rows[qWatermark.sql] = [][][]byte{pureRow(env, account, sec, nano)}
	c := newControl(ctx, f, b, installer)
	t.Cleanup(func() { cancel(); uncertain.Lock(); delete(uncertain.held, c.controlState); uncertain.Unlock() })
	return c, f, cancel
}

func TestControlPureFourConcreteOperations(t *testing.T) {
	c, f, _ := pureFixture(t, true)
	if out, e := c.RegisterFresh(f.key, f.at); e != nil || out.Commit != Committed {
		t.Fatal("fresh registration not confirmed")
	}
	var inserts []string
	for _, sql := range f.calls {
		if strings.HasPrefix(sql, "INSERT") {
			inserts = append(inserts, sql)
		}
	}
	if strings.Join(inserts, "\n") != strings.Join([]string{insertAnchor, insertWatermark, insertLifetime, insertAttempt}, "\n") {
		t.Fatal("registration/FK order changed")
	}
	if at, out, e := c.AdvanceTime(f.at); e != nil || out.Commit != Committed || at != f.at {
		t.Fatal("exact UTC not confirmed")
	}
	if ordinal, out, e := c.ReserveAttempt(f.key.ID); e != nil || out.Commit != Committed || ordinal != 16777216 {
		t.Fatal("last permitted reservation refused")
	}
	f.calls = nil
	loaded, out, e := c.LoadRestartControl()
	if e != nil || out.Commit != Committed || loaded.Binding != f.binding || loaded.AllocationFloor != math.MaxUint64 || loaded.BootstrapGeneration != math.MaxUint64 || loaded.ActiveKey != f.key || loaded.Attempts != 16777216 || loaded.Watermark != f.at {
		t.Fatal("full unsigned control metadata changed")
	}
	anchor, manifest := -1, -1
	for i, sql := range f.calls {
		if sql == qAnchor.sql {
			anchor = i
		}
		if sql == qManifest.sql {
			manifest = i
		}
	}
	if anchor < 0 || manifest <= anchor {
		t.Fatal("authority reload preceded original anchor lock")
	}
	// No live bootstrap row is consulted: its supported deletion is not repaired.
	for _, sql := range f.calls {
		if strings.Contains(sql, "live_principal") {
			t.Fatal("restart resurrects live bootstrap")
		}
	}
}

func TestControlPureEveryApplicationRelationPreventsRegistration(t *testing.T) {
	if len(qEmpty.columns) != 17 {
		t.Fatal("application relation inventory incomplete")
	}
	for i, col := range qEmpty.columns {
		t.Run(col.name, func(t *testing.T) {
			c, f, _ := pureFixture(t, true)
			f.rows[qEmpty.sql][0][i] = []byte("t")
			out, e := c.RegisterFresh(f.key, f.at)
			if e != ErrRejected || out.Commit != RolledBack {
				t.Fatal("existing application state admitted")
			}
			for _, sql := range f.calls {
				if strings.HasPrefix(sql, "INSERT") {
					t.Fatal("existing state modified")
				}
			}
		})
	}
}

func TestControlPureCommitAndCleanupOutcomes(t *testing.T) {
	for _, mode := range []string{"wrong-tag", "commit-error", "commit-status", "commit-close", "commit-expired", "commit-rollback", "commit-rollback-expired", "rollback-error", "rollback-tag", "rollback-expired"} {
		t.Run(mode, func(t *testing.T) {
			c, f, cancel := pureFixture(t, false)
			switch mode {
			case "wrong-tag":
				f.tag["COMMIT"] = "SELECT 1"
			case "commit-error":
				f.errors["COMMIT"] = errors.New("PRIVATE")
			case "commit-status":
				f.hook = func(sql string) {
					if sql == "COMMIT" {
						f.state = 'T'
					}
				}
			case "commit-close":
				f.hook = func(sql string) {
					if sql == "COMMIT" {
						f.dead = true
					}
				}
			case "commit-expired":
				f.hook = func(sql string) {
					if sql == "COMMIT" {
						cancel()
					}
				}
			case "commit-rollback", "commit-rollback-expired":
				f.tag["COMMIT"] = "ROLLBACK"
				if mode == "commit-rollback-expired" {
					f.hook = func(sql string) {
						if sql == "COMMIT" {
							cancel()
						}
					}
				}
			default:
				f.rows[qReserve.sql] = nil
				if mode == "rollback-error" {
					f.errors["ROLLBACK"] = errors.New("PRIVATE")
				}
				if mode == "rollback-tag" {
					f.tag["ROLLBACK"] = "COMMIT"
				}
				if mode == "rollback-expired" {
					f.hook = func(sql string) {
						if sql == "ROLLBACK" {
							cancel()
						}
					}
				}
			}
			n, out, e := c.ReserveAttempt(f.key.ID)
			if n != 0 || e == nil {
				t.Fatal("uncertain/unusable result leaked ordinal")
			}
			switch mode {
			case "commit-rollback":
				if e != ErrRejected || out.Commit != RolledBack {
					t.Fatal("positive commit-as-rollback was not distinguished")
				}
			case "commit-rollback-expired":
				if e != ErrCleanup || out.Commit != CommitUnknown {
					t.Fatal("late rollback acknowledgement released ownership")
				}
			case "commit-expired":
				if e != ErrUnusable || out.Commit != Committed {
					t.Fatal("committed state falsely rolled back")
				}
			case "rollback-error", "rollback-tag", "rollback-expired":
				if e != ErrCleanup || out.Commit != NoCommitAttempt {
					t.Fatal("rollback uncertainty classified as safe")
				}
			default:
				if e != ErrCommitUnknown || out.Commit != CommitUnknown {
					t.Fatal("unknown commit silently reconciled")
				}
			}
			uncertain.Lock()
			_, retained := uncertain.held[c.controlState]
			uncertain.Unlock()
			if mode != "commit-rollback" && !retained || mode == "commit-rollback" && retained {
				t.Fatal("original uncertain connection root lost")
			}
			before := len(f.calls)
			copy := *c
			if _, _, e := copy.ReserveAttempt(f.key.ID); e != ErrRejected || len(f.calls) != before {
				t.Fatal("copy retried or reconciled terminal outcome")
			}
		})
	}
}

func TestControlPureConnectionAdmissionAndLateCallbacks(t *testing.T) {
	for _, mode := range []string{"guard-borrowed", "foreign-role", "fsync-off", "extra-session-row", "late-session", "late-begin", "late-set", "late-query"} {
		t.Run(mode, func(t *testing.T) {
			c, f, cancel := pureFixture(t, false)
			switch mode {
			case "guard-borrowed":
				f.rows[qSession.sql][0][5] = []byte("f")
			case "foreign-role":
				f.rows[qSession.sql][0][0] = []byte("postgres")
			case "fsync-off":
				f.rows[qSession.sql][0][2] = []byte("off")
			case "extra-session-row":
				f.rows[qSession.sql] = append(f.rows[qSession.sql], f.rows[qSession.sql][0])
			default:
				f.hook = func(sql string) {
					if mode == "late-session" && sql == qSession.sql || mode == "late-begin" && sql == beginSQL || mode == "late-set" && strings.HasPrefix(sql, "SET LOCAL") || mode == "late-query" && sql == qReserve.sql {
						cancel()
					}
				}
			}
			ordinal, _, e := c.ReserveAttempt(f.key.ID)
			if ordinal != 0 || e == nil {
				t.Fatal("invalid or late connection admitted")
			}
			if strings.HasPrefix(mode, "late-") && e != ErrCleanup {
				t.Fatal("late callback made cleanup claim")
			}
			if !strings.HasPrefix(mode, "late-") {
				for _, sql := range f.calls {
					if sql == beginSQL {
						t.Fatal("invalid connection entered transaction")
					}
				}
			}
			for _, sql := range f.calls {
				if sql == "COMMIT" {
					t.Fatal("rejected admission committed")
				}
			}
		})
	}
}

func TestControlPureUncertainOriginalSessionAndBegin(t *testing.T) {
	for _, mode := range []string{"nonidle", "closed", "unknown-status", "begin-error-idle", "begin-error-rollback-unknown"} {
		t.Run(mode, func(t *testing.T) {
			c, f, _ := pureFixture(t, false)
			switch mode {
			case "nonidle":
				f.state = 'T'
			case "closed":
				f.dead = true
			case "unknown-status":
				f.state = 'X'
			default:
				f.errors[beginSQL] = errors.New("PRIVATE")
				f.hook = func(sql string) {
					if sql == beginSQL {
						f.state = 'I'
					}
				}
				if mode == "begin-error-rollback-unknown" {
					f.errors["ROLLBACK"] = errors.New("PRIVATE")
				}
			}
			_, out, e := c.ReserveAttempt(f.key.ID)
			uncertain.Lock()
			_, retained := uncertain.held[c.controlState]
			uncertain.Unlock()
			if mode == "begin-error-idle" {
				if e != ErrRejected || out.Commit != RolledBack || retained || f.calls[len(f.calls)-1] != "ROLLBACK" {
					t.Fatal("stale idle replaced explicit rollback acknowledgement")
				}
			} else if e != ErrCleanup || out.Commit != NoCommitAttempt || !retained {
				t.Fatal("unconfirmed original session cleanup hidden")
			}
			before := len(f.calls)
			if _, _, e := c.ReserveAttempt(f.key.ID); e != ErrRejected || len(f.calls) != before {
				t.Fatal("unknown original session reused")
			}
		})
	}
}

func TestControlPureMalformedBindingsAndRestartMetadata(t *testing.T) {
	for _, mode := range []string{"registration-only", "foreign-anchor", "extra-anchor", "singleton", "foreign-account", "manifest", "floor-width", "floor-regression", "bootstrap-prefix", "bootstrap-kind", "missing-ledger", "orphan-ledger", "history-overflow", "foreign-history", "history-generation", "missing-watermark", "bad-nanos"} {
		t.Run(mode, func(t *testing.T) {
			c, f, _ := pureFixture(t, false)
			switch mode {
			case "registration-only":
				f.rows[qAccount.sql] = nil
			case "foreign-anchor":
				f.rows[qAnchor.sql][0][0] = byteaText([]byte{9})
			case "extra-anchor":
				f.rows[qAnchor.sql] = append(f.rows[qAnchor.sql], f.rows[qAnchor.sql][0])
			case "singleton":
				f.rows[qAnchor.sql][0][2] = []byte("2")
			case "foreign-account":
				f.rows[qAccount.sql][0][1] = byteaText([]byte("999999999999"))
			case "manifest":
				f.rows[qManifest.sql][0][14] = []byte("2")
			case "floor-width":
				f.rows[qAccount.sql][0][5] = []byte(`\xff`)
			case "floor-regression":
				f.rows[qAccount.sql][0][5] = []byte(`\x0000000000000001`)
			case "bootstrap-prefix":
				f.rows[qAccount.sql][0][2] = []byte("AROA" + f.bootstrap[4:])
				f.bootstrap = string(f.rows[qAccount.sql][0][2])
				f.rows[qBootstrap.sql][0][2] = []byte(f.bootstrap)
			case "bootstrap-kind":
				f.rows[qBootstrap.sql][0][3] = []byte("2")
			case "missing-ledger":
				f.rows[qLifetimes.sql][0][4] = nil
			case "orphan-ledger":
				f.rows[qLifetimes.sql][0][3] = nil
			case "history-overflow":
				f.rows[qHistoryFloor.sql][0][0] = []byte("65537")
			case "foreign-history":
				f.rows[qHistoryFloor.sql][0][1] = []byte("0")
			case "history-generation":
				f.rows[qHistoryFloor.sql][0][2] = []byte("f")
			case "missing-watermark":
				f.rows[qWatermark.sql] = nil
			case "bad-nanos":
				f.rows[qWatermark.sql][0][3] = []byte("1000000000")
			}
			v, out, e := c.LoadRestartControl()
			if e != ErrRejected || out.Commit != RolledBack || v != (RestartControl{}) {
				t.Fatal("partial/foreign restart state admitted")
			}
		})
	}
}

func TestControlPureFunctionResultsAreExact(t *testing.T) {
	for _, mode := range []string{"zero", "exhausted", "duplicate", "wrong-env", "wrong-account", "wrong-key", "leading-zero", "negative", "time-normalized", "time-null"} {
		t.Run(mode, func(t *testing.T) {
			c, f, _ := pureFixture(t, false)
			timeCase := strings.HasPrefix(mode, "time-")
			q := qReserve
			if timeCase {
				q = qAdvance
			}
			switch mode {
			case "zero":
				f.rows[q.sql] = nil
			case "exhausted":
				f.rows[q.sql][0][3] = []byte("16777217")
			case "duplicate":
				f.rows[q.sql] = append(f.rows[q.sql], f.rows[q.sql][0])
			case "wrong-env":
				f.rows[q.sql][0][0] = byteaText(make([]byte, 16))
			case "wrong-account":
				f.rows[q.sql][0][1] = byteaText([]byte("999999999999"))
			case "wrong-key":
				f.rows[q.sql][0][2] = byteaText(make([]byte, 16))
			case "leading-zero":
				f.rows[q.sql][0][3] = []byte("01")
			case "negative":
				f.rows[q.sql][0][3] = []byte("-1")
			case "time-normalized":
				f.rows[q.sql][0][3] = []byte("0")
			case "time-null":
				f.rows[q.sql][0][2] = nil
			}
			var out Outcome
			var e error
			if timeCase {
				_, out, e = c.AdvanceTime(f.at)
			} else {
				_, out, e = c.ReserveAttempt(f.key.ID)
			}
			if e != ErrRejected || out.Commit != RolledBack {
				t.Fatal("invalid provisional result committed")
			}
		})
	}
}

func TestControlPureProductionRowDescriptorsAndSourceShape(t *testing.T) {
	for _, q := range []querySpec{qSession, qManifest, qEmpty, qRegistration, qAdvance, qReserve, qAnchor, qAccount, qBootstrap, qHistoryFloor, qLifetimes, qWatermark} {
		fields := make([]pgconn.FieldDescription, len(q.columns))
		for i, c := range q.columns {
			fields[i] = pgconn.FieldDescription{Name: c.name, DataTypeOID: c.oid, Format: 0}
		}
		if !fieldDescriptions(fields, q) {
			t.Fatal("fixed text descriptors refused")
		}
		for i := range fields {
			for _, kind := range []string{"name", "oid", "format"} {
				changed := append([]pgconn.FieldDescription{}, fields...)
				switch kind {
				case "name":
					changed[i].Name = "foreign"
				case "oid":
					changed[i].DataTypeOID = 114
				case "format":
					changed[i].Format = 1
				}
				if fieldDescriptions(changed, q) {
					t.Fatal("unchecked driver descriptor accepted")
				}
			}
		}
		if fieldDescriptions(fields[:len(fields)-1], q) {
			t.Fatal("missing field accepted")
		}
	}
	// Fixed bookkeeping functions never acquire another account lock or change
	// catalog identity. Actual native FK/trigger locking remains unqualified.
	for _, q := range []querySpec{qAdvance, qReserve} {
		if strings.Contains(q.sql, "FOR UPDATE") || strings.Contains(q.sql, "account_anchor") || !strings.Contains(q.sql, "::pg_catalog.bytea") {
			t.Fatal("bookkeeping lock/type contract changed")
		}
	}
	for _, q := range []querySpec{qAnchor, qAccount, qWatermark} {
		if strings.Contains(q.sql, "WHERE") || !strings.Contains(q.sql, "LIMIT 2") {
			t.Fatal("singleton query hides foreign state")
		}
	}
}

func TestControlPureInputRefusalAndRedaction(t *testing.T) {
	c, f, _ := pureFixture(t, false)
	if _, e := c.RegisterFresh(f.key, f.at); e != ErrRejected || len(f.calls) != 0 {
		t.Fatal("writer gained offline registration")
	}
	for _, at := range []UTC{{Seconds: -1}, {Nanoseconds: -1}, {Nanoseconds: 1000000000}, {Seconds: 253402300800}} {
		if _, _, e := c.AdvanceTime(at); e != ErrRejected || len(f.calls) != 0 {
			t.Fatal("invalid UTC reached SQL")
		}
	}
	for _, bad := range []*Control{nil, {}, NewInstaller(context.Background(), nil, f.binding), NewWriter(context.Background(), nil, f.binding)} {
		if _, _, e := bad.ReserveAttempt(f.key.ID); e != ErrRejected {
			t.Fatal("invalid production constructor reached SQL")
		}
	}
	for _, v := range []any{c, *c, f.binding, f.key, RestartControl{BootstrapID: "PRIVATE"}} {
		if strings.Contains(fmt.Sprintf("%#v", v), "PRIVATE") || !strings.Contains(fmt.Sprintf("%#v", v), "redacted") {
			t.Fatal("diagnostic formatting exposed internals")
		}
	}
}
