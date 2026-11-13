// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/policy"
)

// Synthetic transport only: no pgx, DB, crypto generation, child/native or FS.
type freshSession struct {
	*fakeSession
	inserts      []string
	args         [][]any
	badInsert    string
	cancelInsert context.CancelFunc
}

func (f *freshSession) query(ctx context.Context, q querySpec, args ...any) ([][][]byte, error) {
	(&hydrationSession{t: f.t, binding: f.binding}).arguments(q, args)
	f.calls = append(f.calls, q.sql)
	if f.hook != nil {
		f.hook(q.sql)
	}
	rows, ok := f.rows[q.sql]
	if !ok {
		f.t.Fatal("unexpected fresh query")
	}
	return rows, f.errors[q.sql]
}
func (f *freshSession) exec(ctx context.Context, sql string, args ...any) (string, error) {
	_, fixed := freshProjection(sql)
	if !fixed {
		return f.fakeSession.exec(ctx, sql, args...)
	}
	f.t.Helper()
	max := 0
	seen := make(map[int]bool)
	for _, m := range placeholders.FindAllStringSubmatch(sql, -1) {
		n, _ := strconv.Atoi(m[1])
		if n > max {
			max = n
		}
		seen[n] = true
	}
	if len(args) != max || len(seen) != max {
		f.t.Fatal("actual fixed INSERT placeholder mismatch")
	}
	env, a := args[0].([]byte)
	account, b := args[1].([]byte)
	if !a || !b || !bytes.Equal(env, f.binding.Environment[:]) || !bytes.Equal(account, f.binding.Account[:]) {
		f.t.Fatal("INSERT context binding drift")
	}
	f.calls = append(f.calls, sql)
	f.inserts = append(f.inserts, sql)
	f.args = append(f.args, append([]any(nil), args...))
	if f.cancelInsert != nil {
		f.cancelInsert()
	}
	if f.badInsert == sql {
		return "INSERT 0 0", nil
	}
	return "INSERT 0 1", nil
}
func freshFixture(t *testing.T) (*Control, *freshSession, context.CancelFunc) {
	c, old, cancel := pureFixture(t, true)
	f := &freshSession{fakeSession: old}
	c.session = f
	r := make([][]byte, 17)
	counts := make([][]byte, 17)
	for i := range r {
		r[i] = text("f")
		counts[i] = text("0")
		if i < 4 {
			counts[i] = text("1")
		}
	}
	f.rows[qForeign.sql] = [][][]byte{r}
	f.rows[qCounts.sql] = [][][]byte{counts}
	f.rows[qRegistration.sql][0][4] = text("0")
	return c, f, cancel
}
func TestFreshPureBeginHoldsOriginalAndAbort(t *testing.T) {
	c, f, _ := freshFixture(t)
	out, e := c.BeginFresh(f.key)
	if e != nil || out.Commit != NoCommitAttempt || f.state != 'T' || c.fresh == nil || c.fresh.phase != freshReady || c.dependencyCtx != nil {
		t.Fatal("stage did not retain original uncommitted transaction")
	}
	before := len(f.calls)
	if _, _, e = c.LoadRestartControl(); e == nil || len(f.calls) != before {
		t.Fatal("ordinary action entered staged connection")
	}
	if _, e = c.BeginFresh(f.key); e == nil || len(f.calls) != before {
		t.Fatal("copied Begin restarted original transaction")
	}
	anchor, manifest := -1, -1
	for i, q := range f.calls {
		if q == qAnchor.sql {
			anchor = i
		}
		if q == qManifest.sql {
			manifest = i
		}
		if q == "COMMIT" || strings.HasPrefix(q, "INSERT") {
			t.Fatal("Begin mutated/committed")
		}
	}
	if anchor < 0 || manifest <= anchor {
		t.Fatal("authority before original anchor")
	}
	out, e = c.AbortFresh()
	if e != nil || out.Commit != RolledBack || f.state != 'I' || c.fresh != nil {
		t.Fatal("explicit abort lacked positive original rollback")
	}
	before = len(f.calls)
	if _, _, e = c.LoadRestartControl(); e == nil || len(f.calls) != before {
		t.Fatal("aborted originalattempt resumed ordinarySQL")
	}

}
func TestFreshPureEveryPartialApplicationRowRefuses(t *testing.T) {
	for index := 4; index < 17; index++ {
		c, f, _ := freshFixture(t)
		f.rows[qCounts.sql][0][index] = text("1")
		out, e := c.BeginFresh(f.key)
		if e != ErrRejected || out.Commit != RolledBack || len(f.inserts) != 0 {
			t.Fatalf("partial application relation%d admitted", index)
		}
	}
	for _, kind := range []string{"registration-counter", "foreign", "duplicate-registration", "wrong-key", "noninstaller"} {
		c, f, _ := freshFixture(t)
		switch kind {
		case "registration-counter":
			f.rows[qRegistration.sql][0][4] = text("1")
		case "foreign":
			f.rows[qForeign.sql][0][12] = text("t")
		case "duplicate-registration":
			f.rows[qRegistration.sql] = append(f.rows[qRegistration.sql], f.rows[qRegistration.sql][0])
		case "wrong-key":
			f.rows[qRegistration.sql][0][2] = byteaText(make([]byte, 16))
		case "noninstaller":
			c.installer = false
		}
		if _, e := c.BeginFresh(f.key); e == nil {
			t.Fatal("unregistered/partial state admitted")
		}
	}
}
func TestFreshPureExpiredActiveAttemptCannotRenewRollback(t *testing.T) {
	c, f, cancel := freshFixture(t)
	f.hook = func(sql string) {
		if sql == qCounts.sql {
			cancel()
		}
	}
	out, e := c.BeginFresh(f.key)
	if e != ErrCleanup || out.Commit != NoCommitAttempt || !c.failed {
		t.Fatal("expired active dependency recovered")
	}
	for _, sql := range f.calls {
		if sql == "ROLLBACK" || sql == "COMMIT" {
			t.Fatal("new SQL cleanup budget after expiry")
		}
	}
	if _, e = c.AbortFresh(); e != ErrCleanup {
		t.Fatal("later abort rescued unknown transaction")
	}
}
func TestFreshPurePrepareInvalidPacketRollsBackWithoutInsert(t *testing.T) {
	c, f, _ := freshFixture(t)
	if _, e := c.BeginFresh(f.key); e != nil {
		t.Fatal(e)
	}
	f.rows[qRegistration.sql][0][4] = text("4")
	out, e := c.PrepareFresh(FreshState{})
	if e != ErrRejected || out.Commit != RolledBack || len(f.inserts) != 0 || !c.failed {
		t.Fatal("invalid packet reached SQL or stage was reusable")
	}
}
func pureFreshPacket(c *Control, f *freshSession) FreshState {
	var in FreshState
	in.Binding = c.binding
	in.Key = f.key
	in.UserID = principalID(1, 1)
	in.UserGeneration = 1
	in.AccessKeyID = "AKIA" + strings.Repeat("A", 16)
	in.KeyGeneration = 2
	in.AllocationFloor = 2
	in.Created = UTC{1, 2}
	in.Signing.Context.Environment = c.binding.Environment
	in.Signing.Context.Account = string(c.binding.Account[:])
	in.Signing.Context.Record[0] = 3
	in.Signing.Context.WrappingKey = f.key.ID
	in.Signing.Context.Purpose = 1
	in.Signing.Bytes = make([]byte, 106)
	for i := range in.EndpointLifetimes {
		in.EndpointLifetimes[i].Binding.Environment = c.binding.Environment
		in.EndpointLifetimes[i].Binding.Account = string(c.binding.Account[:])
		in.EndpointLifetimes[i].RecordID[0] = byte(i + 4)
		in.EndpointLifetimes[i].Purpose = uint16(i + 3)
		in.EndpointLifetimes[i].Slot = uint16(i + 1)
		in.EndpointSecrets[i].Binding = in.EndpointLifetimes[i].Binding
		in.EndpointSecrets[i].RecordID = in.EndpointLifetimes[i].RecordID
		in.EndpointSecrets[i].Purpose = uint16(i + 3)
		in.EndpointSecrets[i].Slot = 1
		in.EndpointSecrets[i].WrappingKeyID = f.key.ID
		in.EndpointSecrets[i].EnvelopeContract = 1
		in.EndpointSecrets[i].PayloadContract = 1
		in.EndpointSecrets[i].Envelope = make([]byte, 108)
	}
	in.Active.Binding = in.EndpointLifetimes[0].Binding
	in.Active.CertificateContract = 1
	in.Active.CursorContract = 1
	in.Active.CA = in.EndpointLifetimes[0].RecordID
	in.Active.Leaf = in.EndpointLifetimes[1].RecordID
	in.Active.Cursor = in.EndpointLifetimes[2].RecordID
	in.Active.CAPurpose = 3
	in.Active.LeafPurpose = 4
	in.Active.CursorPurpose = 5
	for i := range in.Certificates {
		in.Certificates[i].Binding = in.Active.Binding
		in.Certificates[i].RecordID = in.EndpointLifetimes[i].RecordID
		in.Certificates[i].Purpose = uint16(i + 3)
		in.Certificates[i].IssuerID = in.Active.CA
		in.Certificates[i].IssuerPurpose = 3
		in.Certificates[i].Contract = 1
		in.Certificates[i].DER = []byte{0x30, 0}
		in.Certificates[i].Issued.Seconds = 1
		in.Certificates[i].NotBeforeSeconds = 1
		in.Certificates[i].NotAfterSeconds = 2
	}
	for i := range in.Audit {
		in.Audit[i].Binding.Environment = c.binding.Environment
		in.Audit[i].Binding.Account = string(c.binding.Account[:])
		in.Audit[i].Sequence = uint64(i + 1)
		in.Audit[i].EventID[0] = byte(i + 8)
		in.Audit[i].Contract = 1
		in.Audit[i].Canonical = []byte("synthetic framing only\n")
		in.Audit[i].RecordBytes = uint32(len(in.Audit[i].Canonical))
	}
	return in
}
func TestFreshPureActualInsertInventoryBindingsAndTagFailures(t *testing.T) {
	c, f, _ := freshFixture(t)
	f.state = 'T'
	c.streaming = true
	in := pureFreshPacket(c, f)
	if c.insertFresh(c.ctx, in) != nil || len(f.inserts) != 19 {
		t.Fatal("fixed19insert execution failed")
	}
	want := []string{freshObjectSQL, freshObjectSQL, freshUserSQL, freshPolicySQL, freshAccessMetadataSQL, freshSigningSQL, freshEndpointLifetimeSQL, freshEndpointLifetimeSQL, freshEndpointLifetimeSQL, freshCertificateSQL, freshCertificateSQL, freshEndpointEnvelopeSQL, freshEndpointEnvelopeSQL, freshEndpointEnvelopeSQL, freshActiveSQL, freshAccountSQL, freshAuditSQL, freshAuditSQL, freshExportSQL}
	if fmt.Sprint(f.inserts) != fmt.Sprint(want) {
		t.Fatal("FK/atomic insert order drift")
	}
	if f.args[0][2] != in.UserID || f.args[1][2] != in.AccessKeyID || f.args[2][2] != in.UserID || f.args[4][3] != in.UserID || !bytes.Equal(f.args[15][4].([]byte), freshGeneration(2)) {
		t.Fatal("immutable IDs/floor argument drift")
	}
	document, e := policy.Parse(freshBootstrapPolicy, string(c.binding.Account[:]))
	if e != nil || document.Size > 2048 || !policy.Decision([]policy.Document{document}, "iam:CreateUser", "*") || !policy.Decision([]policy.Document{document}, "sts:AssumeRole", "*") {
		t.Fatal("fixed bootstrap authority unavailable")
	}
	c2, f2, _ := freshFixture(t)
	f2.state = 'T'
	c2.streaming = true
	f2.badInsert = freshPolicySQL
	if c2.insertFresh(c2.ctx, pureFreshPacket(c2, f2)) == nil || len(f2.inserts) != 4 {
		t.Fatal("bad INSERT tag allowed later writes")
	}
}
func TestFreshPureCommitAcknowledgementsNeverRescued(t *testing.T) {
	// This directly tests the private acknowledgement tail, not certificate/native
	// admission. Production reaches it only after Prepare+locked/time/cert checks.
	for _, kind := range []string{"positive", "unknown", "wrong-tag", "late-positive", "rollback"} {
		c, f, cancel := freshFixture(t)
		f.state = 'T'
		c.streaming = true
		c.fresh = &freshState{phase: freshPrepared, prepared: HydratedState{Control: RestartControl{Binding: c.binding}}}
		c.retain()
		switch kind {
		case "unknown":
			f.errors["COMMIT"] = errors.New("synthetic commit loss")
		case "wrong-tag":
			f.tag["COMMIT"] = "SET"
		case "late-positive":
			f.hook = func(sql string) {
				if sql == "COMMIT" {
					cancel()
				}
			}
		case "rollback":
			f.tag["COMMIT"] = "ROLLBACK"
		}
		state, out, e := c.commitFreshOriginal(UTC{Seconds: 3})
		switch kind {
		case "positive":
			if e != nil || out.Commit != Committed || state.Control.Watermark.Seconds != 3 {
				t.Fatal("positive commit lost")
			}
		case "late-positive":
			if e != ErrUnusable || out.Commit != Committed || state.Control.Binding != (Binding{}) {
				t.Fatal("late positive called rollback")
			}
		case "rollback":
			if e != ErrRejected || out.Commit != RolledBack {
				t.Fatal("explicit server abort lost")
			}
		default:
			if e != ErrCommitUnknown || out.Commit != CommitUnknown || !c.failed {
				t.Fatal("unknown commit made reusable")
			}
		}
		for _, sql := range f.calls {
			if sql == "ROLLBACK" {
				t.Fatal("unknown sent commit retried/rolled back")
			}
		}
	}
}
func TestFreshPureExpiredStageAndBadPublicTimeRefuse(t *testing.T) {
	c, f, cancel := freshFixture(t)
	if _, e := c.BeginFresh(f.key); e != nil {
		t.Fatal(e)
	}
	before := len(f.calls)
	cancel()
	if _, e := c.PrepareFresh(FreshState{}); e != ErrCleanup || len(f.calls) != before {
		t.Fatal("expired original stage renewed SQL budget")
	}
	c2, f2, _ := freshFixture(t)
	f2.state = 'T'
	c2.fresh = &freshState{phase: freshPrepared, prepared: HydratedState{Control: RestartControl{Watermark: f2.at}}}
	_, out, e := c2.CommitFresh(UTC{})
	if e != ErrRejected || out.Commit != RolledBack {
		t.Fatal("past time gate did not abort")
	}
}
func TestFreshPurePacketSizeWitnessAndClosedProjections(t *testing.T) {
	c, f, _ := freshFixture(t)
	in := pureFreshPacket(c, f)
	for i := range in.Certificates {
		in.Certificates[i].DER = make([]byte, 8192)
	}
	for i := 0; i < 2; i++ {
		in.EndpointSecrets[i].Envelope = make([]byte, 4172)
	}
	for i := range in.Audit {
		in.Audit[i].Canonical = make([]byte, 2048)
		in.Audit[i].RecordBytes = 2048
	}
	b, e := json.Marshal(in)
	if e != nil || len(b) > 65536 {
		t.Fatal("maximum field packet exceeds fixed wire cap")
	}
	t.Logf("maximum shape packet JSON bytes=%d", len(b))
	for _, sql := range freshSQLInventory() {
		p, ok := ProjectionForStatement(sql)
		if !ok || p.CommandTag != "INSERT 0 1" || p.TxStatuses != "T" || p.MaxRows != 0 || len(p.Columns) != 0 {
			t.Fatal("fixed insert projection absent")
		}
		if _, ok = ProjectionForStatement(sql + ";"); ok {
			t.Fatal("uncompiled INSERT accepted")
		}
	}
	if fmt.Sprintf("%v", in) != fmt.Sprintf("%#v", in) {
		t.Fatal("ciphertext packet not redacted")
	}
}

func TestFreshPureAuditIsExactSuccessfulProvisionPair(t *testing.T) {
	c, _, _ := freshFixture(t)
	binding := durableaudit.Binding{Environment: c.binding.Environment, Account: string(c.binding.Account[:])}
	var rows [2]durableaudit.EventRow
	for i := range rows {
		r := durableaudit.Record{Binding: binding, EventID: [16]byte{byte(i + 1)}, RequestID: [16]byte{9}, Sequence: uint64(i + 1), Time: durableaudit.UTC{Seconds: 2}, Service: "operator", Action: "Provision", Phase: "attempt", Result: "attempt"}
		if i == 1 {
			r.Phase = "result"
			r.Result = "success"
		}
		canonical, e := durableaudit.Encode(r)
		if e != nil {
			t.Fatal(e)
		}
		rows[i] = durableaudit.EventRow{Binding: binding, EventID: r.EventID, Sequence: r.Sequence, Contract: 1, Canonical: canonical, RecordBytes: uint32(len(canonical))}
	}
	size := uint64(len(rows[0].Canonical) + len(rows[1].Canonical))
	if validateFreshAudit(c.ctx, rows, c.binding, UTC{Seconds: 1}, UTC{Seconds: 3}, size) != nil {
		t.Fatal("valid successfulProvisionpair refused")
	}
	for i := range rows {
		r, e := durableaudit.Parse(rows[i].Canonical)
		if e != nil {
			t.Fatal(e)
		}
		r.Phase = "result"
		r.Result = "error"
		r.Code = "InternalFailure"
		rows[i].Canonical, e = durableaudit.Encode(r)
		if e != nil {
			t.Fatal(e)
		}
		rows[i].RecordBytes = uint32(len(rows[i].Canonical))
	}
	size = uint64(len(rows[0].Canonical) + len(rows[1].Canonical))
	if validateFreshAudit(c.ctx, rows, c.binding, UTC{Seconds: 1}, UTC{Seconds: 3}, size) == nil {
		t.Fatal("two canonical standaloneerrors committed as successfulprovision")
	}
}

func TestFreshPureSequentialAllocationsAndFullUint64(t *testing.T) {
	c, f, _ := freshFixture(t)
	in := pureFreshPacket(c, f)
	if !freshAllocationValid(in) {
		t.Fatal("valid userthenkey sequence refused")
	}
	in.UserGeneration = 2
	in.UserID = principalID(1, 2)
	in.KeyGeneration = 1
	if freshAllocationValid(in) {
		t.Fatal("key allocatedbeforebootstrapuser admitted")
	}
	in.UserGeneration = math.MaxUint64 - 1
	in.UserID = principalID(1, in.UserGeneration)
	in.KeyGeneration = math.MaxUint64
	in.AllocationFloor = math.MaxUint64
	if !freshAllocationValid(in) {
		t.Fatal("fulluint64 allocation truncated")
	}
	in.AllocationFloor--
	if freshAllocationValid(in) {
		t.Fatal("floor does not cover key")
	}
}
func TestFreshPureReadbackBindsExactPreparedBytes(t *testing.T) {
	c, f, _ := freshFixture(t)
	in := pureFreshPacket(c, f)
	doc, e := policy.Parse(freshBootstrapPolicy, string(c.binding.Account[:]))
	if e != nil {
		t.Fatal(e)
	}
	state := HydratedState{Control: RestartControl{Binding: in.Binding, ActiveKey: in.Key, WrappingLifetimes: 1, BootstrapID: in.UserID, BootstrapGeneration: in.UserGeneration, AllocationFloor: in.AllocationFloor}, Principals: []Principal{{ID: in.UserID, Kind: 1, Generation: in.UserGeneration, Name: "bootstrap", Path: "/", ARN: "arn:aws:iam::" + string(in.Binding.Account[:]) + ":user/bootstrap", Created: in.Created, Policies: []InlinePolicy{{Name: "bootstrap-admin", Document: doc}}}}, Credentials: []Credential{{ID: in.AccessKeyID, OwnerID: in.UserID, Kind: 3, Generation: in.KeyGeneration, Status: "Active", Issued: in.Created, Secret: in.Signing}}, Endpoint: EndpointMaterial{Secrets: in.EndpointSecrets, CA: in.Certificates[0].DER, Leaf: in.Certificates[1].DER, Lifetimes: 3, Certificates: 2}, Audit: durableaudit.Summary{Records: 2, PendingRecords: 2, PendingBytes: uint64(len(in.Audit[0].Canonical) + len(in.Audit[1].Canonical))}}
	if !FreshReadbackMatches(state, in) {
		t.Fatal("literal matching readback refused")
	}
	state.Credentials[0].Status = "Inactive"
	if FreshReadbackMatches(state, in) {
		t.Fatal("different valid metadata accepted")
	}
	state.Credentials[0].Status = "Active"
	state.Endpoint.CA = append([]byte(nil), state.Endpoint.CA...)
	state.Endpoint.CA[0] ^= 1
	if FreshReadbackMatches(state, in) {
		t.Fatal("ciphertext/publicbytes binding drift accepted")
	}
}
