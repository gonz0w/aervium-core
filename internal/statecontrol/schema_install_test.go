// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Entirely literal public metadata and synchronous fake SQL callbacks. No
// connection, driver configuration, filesystem, child, crypto/key or credential
// operation is performed. SHA256 checks public source declarations only.
type schemaPureSession struct {
	t           *testing.T
	state       byte
	dead        bool
	role        string
	rows        map[string][][][]byte
	calls       []string
	failSQL     string
	failStep    int
	planStep    int
	commitTag   string
	commitErr   error
	rollbackErr error
	hook        func(string)
}

func (f *schemaPureSession) status() byte { return f.state }
func (f *schemaPureSession) closed() bool { return f.dead }
func (f *schemaPureSession) exec(ctx context.Context, sql string, args ...any) (string, error) {
	f.t.Helper()
	if len(args) != 0 || !live(ctx) {
		f.t.Fatal("unbounded or parameterized fixed DDL")
	}
	f.calls = append(f.calls, sql)
	if f.hook != nil {
		defer f.hook(sql)
	}
	if sql == "ROLLBACK" {
		if f.rollbackErr != nil {
			return "", f.rollbackErr
		}
		f.state = 'I'
		f.role = "postgres"
		return "ROLLBACK", nil
	}
	if sql == "COMMIT" {
		if f.commitErr != nil {
			return "", f.commitErr
		}
		f.state = 'I'
		if f.commitTag != "" {
			return f.commitTag, nil
		}
		return "COMMIT", nil
	}
	if sql == schemaInstallBegin {
		f.state = 'T'
		return "BEGIN", nil
	}
	if sql == f.failSQL {
		f.state = 'E'
		return "", errors.New("synthetic source failure")
	}
	p, ok := SchemaInstallProjection(sql)
	if !ok {
		p, ok = ProjectionForStatement(sql)
	}
	if !ok || p.MaxRows != 0 || p.TxStatuses != "T" || f.state != 'T' {
		f.t.Fatal("uncompiled schema statement")
	}
	if strings.HasPrefix(p.ID, "schema-step-") {
		step := f.planStep
		f.planStep++
		if step == f.failStep {
			f.state = 'E'
			return "", errors.New("synthetic fixed step failure")
		}
	}
	if strings.HasPrefix(sql, "CREATE TABLE ") || strings.HasPrefix(sql, "CREATE SCHEMA ") || strings.HasPrefix(sql, "CREATE UNIQUE INDEX ") {
		if f.role != "aervium_storage_owner" {
			f.t.Fatal("wrong actual creator")
		}
	}
	if strings.HasPrefix(sql, "CREATE FUNCTION ") && f.role != "aervium_bookkeeping_executor" {
		f.t.Fatal("wrong function creator")
	}
	if strings.HasPrefix(sql, "SET LOCAL ROLE ") {
		f.role = strings.TrimSuffix(strings.TrimPrefix(sql, "SET LOCAL ROLE "), ";")
	}
	if sql == "RESET ROLE;" {
		f.role = "postgres"
	}
	return p.CommandTag, nil
}
func (f *schemaPureSession) query(ctx context.Context, q querySpec, args ...any) ([][][]byte, error) {
	f.t.Helper()
	if !live(ctx) {
		f.t.Fatal("expired callback entry")
	}
	f.calls = append(f.calls, q.sql)
	if q.sql == qSchemaTarget.sql {
		if len(args) != 1 || args[0] != "aervium_lab" {
			f.t.Fatal("selected database not bound")
		}
	} else if len(args) != 0 {
		f.t.Fatal("unexpected query arguments")
	}
	if f.hook != nil {
		defer f.hook(q.sql)
	}
	if q.sql == f.failSQL {
		return nil, errors.New("synthetic query failure")
	}
	rows, ok := f.rows[q.sql]
	if !ok {
		f.t.Fatal("uncompiled schema query")
	}
	result := make([][][]byte, len(rows))
	for i, row := range rows {
		result[i] = make([][]byte, len(row))
		for j, b := range row {
			result[i][j] = bytes.Clone(b)
		}
	}
	if q.sql == qSchemaSession.sql && f.role != "postgres" {
		result[0][0] = []byte(f.role)
	}
	return result, nil
}
func schemaPureRows(values ...string) [][][]byte {
	r := make([][]byte, len(values))
	for i, v := range values {
		r[i] = []byte(v)
	}
	return [][][]byte{r}
}
func schemaPure(t *testing.T) (*SchemaInstaller, *schemaPureSession, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4900*time.Millisecond)
	t.Cleanup(cancel)
	f := &schemaPureSession{t: t, state: 'I', role: "postgres", rows: map[string][][][]byte{}, failStep: -1}
	f.rows[qSession.sql] = schemaPureRows("postgres", "postgres", "on", "on", "on", "t", "hex")
	f.rows[qSchemaSession.sql] = schemaPureRows("postgres", "postgres", "on", "on", "on", "t", "hex")
	f.rows[qSchemaTarget.sql] = schemaPureRows("t", "t", "t", "t")
	for _, name := range []string{"aervium_runtime", "aervium_storage_owner", "aervium_migrator", "aervium_bookkeeping_executor"} {
		login := "f"
		if name == "aervium_runtime" || name == "aervium_migrator" {
			login = "t"
		}
		f.rows[qSchemaRoles.sql] = append(f.rows[qSchemaRoles.sql], schemaPureRows(name, "f", "f", "f", "f", login, "f", "f", "-1", "t", "t")[0])
	}
	f.rows[qSchemaMembership.sql] = schemaPureRows("f")
	f.rows[qSchemaScope.sql] = schemaPureRows("f", "f", "f")
	f.rows[qSchemaDefaults.sql] = [][][]byte{}
	f.rows[qSchemaDatabaseGrants.sql] = schemaPureRows("f")
	manifest := make([]string, 16)
	for i := 0; i < 15; i++ {
		manifest[i] = "1"
	}
	manifest[15] = `\x3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8`
	f.rows[qManifest.sql] = schemaPureRows(manifest...)
	empty := make([]string, 17)
	for i := range empty {
		empty[i] = "f"
	}
	f.rows[qEmpty.sql] = schemaPureRows(empty...)
	return newSchemaInstaller(ctx, f, "aervium_lab"), f, cancel
}
func schemaPureRelease(x *SchemaInstaller) {
	// Only the original synthetic test object; never any native/historical root.
	x.state.c.release()
}
func TestSchemaInstallPureConcreteStages(t *testing.T) {
	x, f, _ := schemaPure(t)
	t.Cleanup(func() { schemaPureRelease(x) })
	if out, e := x.Prepare(); e != nil || out.Commit != NoCommitAttempt || f.state != 'T' || f.role != "postgres" {
		t.Fatal("original prepared transaction", out, e)
	}
	for _, q := range f.calls {
		if q == "COMMIT" {
			t.Fatal("prepare committed")
		}
	}
	ddl := 0
	for _, q := range f.calls {
		if strings.HasPrefix(q, "CREATE ") {
			ddl++
		}
	}
	if ddl != 27 {
		t.Fatal("fixed schema/22objects inventory", ddl)
	}
	if out, e := x.Commit(); e != nil || out.Commit != Committed || f.state != 'I' {
		t.Fatal("exact commit", out, e)
	}
	n := len(f.calls)
	copy := *x
	if _, e := copy.Commit(); e == nil || len(f.calls) != n {
		t.Fatal("commit replay")
	}
	if p := NewSchemaInstaller(context.Background(), nil, "aervium_lab"); p == nil {
		t.Fatal("effectfree refusal constructor")
	}
}
func TestSchemaInstallPureEveryDDLFailureRollsBack(t *testing.T) {
	steps, ok := schemaInstallPlan("aervium_lab")
	if !ok {
		t.Fatal("plan")
	}
	for i := range steps {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			x, f, _ := schemaPure(t)
			t.Cleanup(func() { schemaPureRelease(x) })
			f.failStep = i
			out, e := x.Prepare()
			if e != ErrRejected || out.Commit != RolledBack || f.state != 'I' {
				t.Fatal("failed DDL not definitely aborted", out, e)
			}
			if f.planStep != i+1 {
				t.Fatal("did not inject original selected step", f.planStep, i)
			}
			for _, q := range f.calls {
				if q == "COMMIT" {
					t.Fatal("failed plan committed")
				}
			}
			n := len(f.calls)
			if _, e = x.Prepare(); e == nil || len(f.calls) != n {
				t.Fatal("failed plan replay")
			}
		})
	}
}

func TestSchemaInstallPureAllApplicationRelationsStayEmpty(t *testing.T) {
	for i := 0; i < 17; i++ {
		x, f, _ := schemaPure(t)
		f.rows[qEmpty.sql][0][i] = []byte("t")
		out, e := x.Prepare()
		if e != ErrRejected || out.Commit != RolledBack {
			t.Fatal("nonempty installed relation admitted", i, out, e)
		}
		for _, sql := range f.calls {
			if sql == "COMMIT" {
				t.Fatal("nonempty state committed")
			}
		}
		schemaPureRelease(x)
	}
}
func TestSchemaInstallPurePreflightBeforeEffects(t *testing.T) {
	for _, which := range []string{"role", "membership", "scope", "default", "database-grant", "target", "borrowed-guard"} {
		t.Run(which, func(t *testing.T) {
			x, f, _ := schemaPure(t)
			t.Cleanup(func() { schemaPureRelease(x) })
			switch which {
			case "role":
				f.rows[qSchemaRoles.sql][0][1] = []byte("t")
			case "membership":
				f.rows[qSchemaMembership.sql][0][0] = []byte("t")
			case "scope":
				f.rows[qSchemaScope.sql][0][2] = []byte("t")
			case "default":
				f.rows[qSchemaDefaults.sql] = schemaPureRows("aervium_runtime", "f", "t", "t")
			case "database-grant":
				f.rows[qSchemaDatabaseGrants.sql][0][0] = []byte("t")
			case "target":
				f.rows[qSchemaTarget.sql][0][0] = []byte("f")
			case "borrowed-guard":
				f.rows[qSession.sql][0][5] = []byte("f")
			}
			out, e := x.Prepare()
			if e == nil || out.Commit == Committed {
				t.Fatal("invalid preflight admitted")
			}
			for _, q := range f.calls {
				if strings.HasPrefix(q, "CREATE ") || strings.HasPrefix(q, "ALTER DEFAULT") || strings.HasPrefix(q, "GRANT ") || strings.HasPrefix(q, "REVOKE ") {
					t.Fatal("preflight mutated schema/privileges")
				}
			}
		})
	}
	x, f, _ := schemaPure(t)
	t.Cleanup(func() { schemaPureRelease(x) })
	f.rows[qSchemaDefaults.sql] = schemaPureRows("aervium_storage_owner", "f", "t", "t")
	if _, e := x.Prepare(); e != nil {
		t.Fatal("exact safe creator default refused", e)
	}
	if out, e := x.Abort(); e != nil || out.Commit != RolledBack {
		t.Fatal("positive explicit abort", out, e)
	}
}
func TestSchemaInstallPureCommitAndCleanupKnowledge(t *testing.T) {
	for _, mode := range []string{"unknown", "wrong-tag", "rolled-back", "late-commit", "late-prepare", "abort-error", "late-abort"} {
		t.Run(mode, func(t *testing.T) {
			x, f, cancel := schemaPure(t)
			t.Cleanup(func() { schemaPureRelease(x) })
			if mode == "late-prepare" {
				f.hook = func(sql string) {
					if sql == qManifest.sql {
						cancel()
					}
				}
				out, e := x.Prepare()
				if e != ErrCleanup || out.Commit != NoCommitAttempt {
					t.Fatal("expired dependency renewed rollback", out, e)
				}
				return
			}
			if _, e := x.Prepare(); e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "unknown":
				f.commitErr = errors.New("synthetic sent commit")
			case "wrong-tag":
				f.commitTag = "SELECT 1"
			case "rolled-back":
				f.commitTag = "ROLLBACK"
			case "late-commit":
				f.hook = func(sql string) {
					if sql == "COMMIT" {
						cancel()
					}
				}
			case "abort-error":
				f.rollbackErr = errors.New("synthetic original close uncertainty")
			case "late-abort":
				f.hook = func(sql string) {
					if sql == "ROLLBACK" {
						cancel()
					}
				}
			}
			var out Outcome
			var e error
			if strings.Contains(mode, "abort") {
				out, e = x.Abort()
				if e != ErrCleanup || out.Commit != NoCommitAttempt {
					t.Fatal("unconfirmed abort", out, e)
				}
			} else {
				out, e = x.Commit()
				switch mode {
				case "rolled-back":
					if e != ErrRejected || out.Commit != RolledBack {
						t.Fatal(out, e)
					}
				case "late-commit":
					if e != ErrUnusable || out.Commit != Committed {
						t.Fatal(out, e)
					}
				default:
					if e != ErrCommitUnknown || out.Commit != CommitUnknown {
						t.Fatal(out, e)
					}
				}
			}
			n := len(f.calls)
			_, _ = x.Abort()
			if len(f.calls) != n {
				t.Fatal("unknown outcome reconciled/retried")
			}
		})
	}
}
func TestSchemaInstallPureOriginalContextAndCopies(t *testing.T) {
	x, f, _ := schemaPure(t)
	t.Cleanup(func() { schemaPureRelease(x) })
	copy := *x
	if _, e := copy.Prepare(); e != nil {
		t.Fatal(e)
	}
	if out, e := x.Prepare(); e != ErrRejected || out.Commit != RolledBack {
		t.Fatal("duplicate phase did not abort original", out, e)
	}
	n := len(f.calls)
	if _, e := copy.Commit(); e == nil || len(f.calls) != n {
		t.Fatal("copy reused aborted plan")
	}
	for _, database := range []string{"", "Aervium", "0a", "x;DROP DATABASE x", "x\"", "a.b", strings.Repeat("a", 64)} {
		ctx, end := context.WithTimeout(context.Background(), time.Second)
		p := newSchemaInstaller(ctx, f, database)
		_, e := p.Prepare()
		end()
		if e == nil || len(f.calls) != n {
			t.Fatal("invalid metadata effects")
		}
	}
	for _, ctx := range []context.Context{context.Background()} {
		p := newSchemaInstaller(ctx, f, "aervium_lab")
		if _, e := p.Prepare(); e == nil || len(f.calls) != n {
			t.Fatal("unbounded constructor")
		}
	}
}
func TestSchemaInstallPureFixedProjectionAndSource(t *testing.T) {
	steps, ok := schemaInstallPlan("aervium_lab")
	if !ok || len(steps) != 150 {
		t.Fatal("fixed step inventory")
	}
	creates := map[string]bool{}
	sqlBytes := 0
	templates := 0
	for _, step := range steps {
		sqlBytes += len(step.sql) + 6
		p, ok := SchemaInstallProjection(step.sql)
		if !ok || p.CommandTag != step.tag || p.TxStatuses != "T" || p.MaxRows != 0 {
			t.Fatal("fixed step not framed")
		}
		if strings.Contains(step.sql, `DATABASE "aervium_lab"`) {
			templates++
		}
		if strings.HasPrefix(step.sql, "CREATE ROLE ") || strings.HasPrefix(step.sql, "CREATE DATABASE ") || strings.HasPrefix(step.sql, "DROP ") || strings.Contains(step.sql, "\\gexec") {
			t.Fatal("fixture authority leaked")
		}
		if strings.HasPrefix(step.sql, "CREATE ") {
			h := sha256.Sum256([]byte(step.sql))
			creates[hex.EncodeToString(h[:])] = true
		}
	}
	if templates != 4 || sqlBytes+2*len(steps)*128 > 131072 {
		t.Fatal("bounded compiled send plan", sqlBytes)
	}
	// Independent exact declaration hashes from the admitted source inventory.
	for _, h := range schemaPureDeclarationHashes {
		if !creates[h] {
			t.Fatal("source declaration drift", h)
		}
	}
	for _, sql := range []string{`DROP TABLE aervium_identity.account_state;`, `GRANT CONNECT ON DATABASE "" TO aervium_runtime, aervium_migrator;`, `REVOKE ALL ON DATABASE " FROM PUBLIC;`, `GRANT CREATE ON DATABASE "a"; DROP ROLE postgres; --" TO aervium_storage_owner;`, `GRANT CREATE ON DATABASE "Aervium" TO aervium_storage_owner;`} {
		if _, ok := SchemaInstallProjection(sql); ok {
			t.Fatal("caller SQL/identifier admitted")
		}
	}
	for _, sql := range []string{schemaInstallBegin, qSchemaSession.sql} {
		if _, ok := SchemaInstallProjection(sql); !ok {
			t.Fatal("fixed phase missing")
		}
	}
	fields := make([]pgconn.FieldDescription, len(qSchemaRoles.columns))
	for i, c := range qSchemaRoles.columns {
		fields[i] = pgconn.FieldDescription{Name: c.name, DataTypeOID: c.oid, Format: 0}
	}
	if !fieldDescriptions(fields, qSchemaRoles) || !strings.Contains(qSchemaRoles.sql, "rolconnlimit::pg_catalog.int8") {
		t.Fatal("actual role wire type")
	}
	fields[8].DataTypeOID = 23
	if fieldDescriptions(fields, qSchemaRoles) {
		t.Fatal("int4 accepted as full integer")
	}
}

var schemaPureDeclarationHashes = []string{
	"8496230fd41fa34eb715207905819aca9836b0bb0c8df242526a5fdc33ab4ca1", // aervium_bookkeeping.account_anchor
	"98696460bfd05b04e77bf0efcd4cfd76e7ed3c05887ba9af558cf2f882d60d12", // aervium_bookkeeping.wrapping_key_lifetime
	"552c35aab543cc990f400ba38061ab7c961a2a28385875c148bddcf632396aee", // aervium_bookkeeping.encryption_attempt
	"fb263f030aadc98c0b06710e4aa8a80e7275c8f5b48ed6b9d96798e47d32dbd7", // aervium_bookkeeping.decision_watermark
	"2226d821cd627b62f631b62862a57106737e88c852df3a5fefb44d2d6d0f9525", // aervium_bookkeeping.reserve_attempt
	"44fc13c04cc480abab2f79db408489e0acf2fe9444942a209861ae9ae0a61d03", // aervium_bookkeeping.advance_time
	"5aa9d97c2e2cc6c878c3cf8b927424b829b4f5389161546aa473a5937674bb69", // aervium_identity.object_lifetime
	"38f72d6fbd43615246add4f445349aadfeb6b93c5d082322255d3ef8e545ed29", // aervium_identity.account_state
	"b8b4e99cf09304a34b4202dd73b35fb8acd52b603fe79bdc28b2f4cbee464706", // aervium_identity.live_principal
	"0a39c6e57c328fc114c93cd913c912b6344a818c1b700ca3a3052e6843b8ebaa", // aervium_identity.live_principal_name
	"6e946561ebe881906552c6a896941a23f08bb0c9d05fb779d37750df4cdb68d3", // aervium_identity.inline_policy
	"bca03873bab4abe2a47f916a3c8e0ad395a32bf9ad7452b13355373f16f9583b", // aervium_identity.trust_binding
	"9902d902156c46b2aef8b8e797cc346da2337f5507ff17b27beec1bf9d14e64d", // aervium_identity.live_credential
	"2e2670e7be271e38ec2a0443db5ad082b3324e401c4a84a3e44000f06396e3ba", // aervium_identity.live_session_slot
	"62ad7acf7ca864da8a1a3d2bd87dee998947294cd6e50d71f0c4fe31a47596e2", // aervium_identity.credential_secret
	"8ddb786fa0b3fa55ef4f7c4f865d72b77c60fa371beb0b0d2374d7afefde4c58", // aervium_audit.audit_event
	"424d87822ff938fc587c9052726f1dc13cdc1c33bd02edbf4e24929901eef667", // aervium_audit.export_state
	"479e89d72e5d1b622c8d55eb0e1e002edd830a2c23be3fb722c7a69f2a599729", // aervium_endpoint.record_lifetime
	"37763702fc6f68e6d61a03b8579483513dc834cd9af8dbd5bc18088f7838e605", // aervium_endpoint.certificate
	"6546b6361d1e2b798ab33bdbcaf8d4599cec341d977860d283ca51ec1b5fee8b", // aervium_endpoint.live_secret
	"fb22c3be025d1aaae584bd50c71dd179e69b1365180012bed8df02e5733ba001", // aervium_endpoint.active_state
	"af91f236eda3f5efbc3b0a11dfab8c1f3bdbc1f2837523c2d5d4c6f18def7da0", // aervium_manifest.installation
}
