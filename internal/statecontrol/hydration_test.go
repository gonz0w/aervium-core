// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/policy"
)

// Entirely synthetic session: never pgx, filesystem, socket, child or SQL server.
type hydrationSession struct {
	t       *testing.T
	binding Binding
	state   byte
	queryFn func(context.Context, querySpec, []any) ([][][]byte, error)
	execFn  func(context.Context, string) (string, error)
	calls   []string
}

func (s *hydrationSession) status() byte { return s.state }
func (s *hydrationSession) closed() bool { return false }
func (s *hydrationSession) query(ctx context.Context, q querySpec, args ...any) ([][][]byte, error) {
	s.calls = append(s.calls, q.sql)
	s.arguments(q, args)
	return s.queryFn(ctx, q, args)
}
func (s *hydrationSession) exec(ctx context.Context, q string, _ ...any) (string, error) {
	s.calls = append(s.calls, q)
	if s.execFn != nil {
		return s.execFn(ctx, q)
	}
	switch q {
	case beginSQL:
		s.state = 'T'
		return "BEGIN", nil
	case "COMMIT":
		s.state = 'I'
		return "COMMIT", nil
	case "ROLLBACK":
		s.state = 'I'
		return "ROLLBACK", nil
	}
	return "SET", nil
}
func hydrationFixture(t *testing.T) (*hydration, context.Context, *hydrationSession) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	b := Binding{Environment: [16]byte{1}}
	copy(b.Account[:], "123456789012")
	s := &hydrationSession{state: 'T', t: t, binding: b}
	c := newControl(ctx, s, b, false)
	h := &hydration{c: c, objects: make(map[string]lifetime), secretIDs: make(map[[16]byte]bool), keys: map[[16]byte]bool{{2}: true}, principals: make(map[string]int), credentials: make(map[string]int)}
	h.state.Control = RestartControl{Binding: b, ActiveKey: KeyLifetime{ID: [16]byte{2}, Slot: 1}, WrappingLifetimes: 1, AllocationFloor: 99, Watermark: UTC{2000, 0}}
	return h, ctx, s
}
func boundRow(h *hydration, v ...[]byte) [][]byte {
	return append([][]byte{byteaText(h.c.binding.Environment[:]), byteaText(h.c.binding.Account[:])}, v...)
}
func text(s string) []byte { return []byte(s) }
func generation(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return byteaText(b[:])
}
func principalID(kind uint16, g uint64) string {
	var b [11]byte
	binary.BigEndian.PutUint64(b[:8], g)
	prefix := "AIDA"
	if kind == 2 {
		prefix = "AROA"
	}
	return prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])[:17]
}
func TestHydrationPureHistoryPaginationAndCompleteness(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	id := principalID(1, 1)
	h.state.Control.BootstrapID = id
	h.state.Control.BootstrapGeneration = 1
	row := boundRow(h, text(id), text("1"), text("1"), generation(1), nil, text("arn:aws:iam::123456789012:user/deleted"))
	pages := 0
	s.queryFn = func(_ context.Context, q querySpec, args []any) ([][][]byte, error) {
		if q.sql != qObjects.sql {
			t.Fatal("unexpected query")
		}
		pages++
		if args[2].(int32) == 0 {
			return [][][]byte{row}, nil
		}
		return nil, nil
	}
	if h.history(ctx) != nil || pages != 2 || len(h.objects) != 1 {
		t.Fatal("deleted bootstrap immutable history not retained")
	}
	for _, mutation := range []func([][]byte){func(r [][]byte) { r[4] = text("0") }, func(r [][]byte) { r[5] = generation(0) }, func(r [][]byte) { r[7] = text("arn:aws:iam::999999999999:user/deleted") }, func(r [][]byte) { r[6] = byteaText(make([]byte, 16)) }} {
		h2, ctx2, s2 := hydrationFixture(t)
		h2.state.Control.BootstrapID = id
		h2.state.Control.BootstrapGeneration = 1
		bad := append([][]byte(nil), row...)
		mutation(bad)
		s2.queryFn = func(context.Context, querySpec, []any) ([][][]byte, error) { return [][][]byte{bad}, nil }
		if h2.history(ctx2) == nil {
			t.Fatal("malformed history admitted")
		}
	}
	// Count completeness rejects a row hidden by an invalid keyset kind/slot.
	s.queryFn = func(context.Context, querySpec, []any) ([][][]byte, error) {
		r := make([][]byte, 17)
		for i := range r {
			r[i] = text("0")
		}
		r[0] = text("2")
		return [][][]byte{r}, nil
	}
	if h.complete(ctx) == nil {
		t.Fatal("unscanned extra row admitted")
	}
	// Independent literal table cardinalities, in the admitted17relation order.
	h.state.Audit.Records = 1
	h.state.Endpoint.Lifetimes = 3
	h.state.Endpoint.Certificates = 2
	counts := []string{"1", "1", "1", "1", "1", "1", "0", "0", "0", "0", "0", "1", "1", "3", "2", "3", "1"}
	s.queryFn = func(context.Context, querySpec, []any) ([][][]byte, error) {
		row := make([][]byte, len(counts))
		for i, v := range counts {
			row[i] = text(v)
		}
		return [][][]byte{row}, nil
	}
	if h.complete(ctx) != nil {
		t.Fatal("literal complete cardinalities refused")
	}
	for i, old := range counts {
		n, _ := strconv.Atoi(old)
		counts[i] = strconv.Itoa(n + 1)
		if h.complete(ctx) == nil {
			t.Fatal("extra row in application relation admitted")
		}
		counts[i] = old
	}
}
func TestHydrationPureSavedTrustBindingAndOrdinals(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	user := principalID(1, 7)
	arn := "arn:aws:iam::123456789012:user/former"
	h.objects[user] = lifetime{kind: 1, generation: 7, arn: sha256.Sum256([]byte(arn))}
	role := principalID(2, 9)
	raw := []byte(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + arn + `"}}}`)
	row := boundRow(h, text(role), text("2"), text("0"), text("0"), text("1"), text(arn), text("f"), text(user), text("1"))
	s.queryFn = func(_ context.Context, _ querySpec, args []any) ([][][]byte, error) {
		if args[3].(int32) == 0 {
			return [][][]byte{row}, nil
		}
		return nil, nil
	}
	doc, e := h.trust(ctx, role, raw)
	if e != nil || doc.Statements[0].Principals[0].UserID != user {
		t.Fatal("saved deleted-user binding lost")
	}
	row[4] = text("1")
	if _, e = h.trust(ctx, role, raw); e == nil {
		t.Fatal("wrong source ordinal admitted")
	}
}
func TestHydrationPureCredentialsPreserveExpiredAndEnvelope(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	role := principalID(2, 1)
	id := "ASIAAAAAAAAAAAAAAAAA"
	h.principals[role] = 0
	h.state.Principals = []Principal{{ID: role, Kind: 2, MaxSessionSeconds: 3600}}
	h.objects[id] = lifetime{kind: 4, generation: 2, secret: [16]byte{3}}
	row := boundRow(h, text(id), text("4"), text(role), text("2"), text("1"), nil, text("old-session"), byteaText(make([]byte, 32)), text("10"), text("7"), text("910"), text("7"))
	s.queryFn = func(_ context.Context, q querySpec, args []any) ([][][]byte, error) {
		if q.sql == qCredentials.sql {
			if args[3].(string) == "" {
				return [][][]byte{row}, nil
			}
			return nil, nil
		}
		if q.sql == qSecrets.sql {
			if args[2].(string) != "" {
				return nil, nil
			}
			envelope := make([]byte, 106)
			copy(envelope, "AERVSEC\x00")
			binary.BigEndian.PutUint16(envelope[8:10], 1)
			envelope[10] = 1
			envelope[11] = 2
			envelope[12] = 2
			binary.BigEndian.PutUint32(envelope[28:32], 74)
			return [][][]byte{boundRow(h, text(id), text("4"), byteaText([]byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), text("2"), byteaText([]byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), text("1"), text("1"), byteaText(envelope))}, nil
		}
		t.Fatal("unexpected query")
		return nil, nil
	}
	if h.liveCredentials(ctx) != nil || len(h.state.Credentials) != 1 || h.state.Credentials[0].Expires.Seconds != 910 || h.secrets(ctx) != nil {
		t.Fatal("expired session discarded or sealed bytes not bound")
	}
	h.state.Credentials[0].Secret.Bytes[11] = 1
	if credentialEnvelope(h.state.Credentials[0].Secret.Bytes, 2, [16]byte{2}) {
		t.Fatal("purpose substitution admitted")
	}
}
func TestHydrationPureProjectionClosedInventory(t *testing.T) {
	seen := make(map[string]bool)
	for _, entry := range projectionQueries() {
		p, ok := ProjectionForStatement(entry.q.sql)
		if !ok || p.ID == "" || seen[p.ID] || len(p.Columns) != len(entry.q.columns) || p.MaxRows != entry.q.max {
			t.Fatal("projection inventory mismatch")
		}
		seen[p.ID] = true
		for i, c := range p.Columns {
			if c.Name != entry.q.columns[i].name || c.OID != entry.q.columns[i].oid || c.Format != 0 || c.MaxBytes != entry.q.columns[i].width {
				t.Fatal("wire projection mismatch")
			}
		}
		p.Columns[0].Name = "mutated"
		again, _ := ProjectionForStatement(entry.q.sql)
		if again.Columns[0].Name == "mutated" {
			t.Fatal("projection aliases compiled source")
		}
	}
	for _, q := range []string{"SELECT 1", qObjects.sql + ";", "SET LOCAL statement_timeout = '0ms'", "SET LOCAL statement_timeout = '050ms'", "SET LOCAL statement_timeout = '5001ms'", "SET LOCAL statement_timeout = '1ms';"} {
		if _, ok := ProjectionForStatement(q); ok {
			t.Fatal("uncompiled SQL accepted")
		}
	}
	for _, q := range []string{beginSQL, "COMMIT", "ROLLBACK", "SET LOCAL statement_timeout = '5000ms'", "SET LOCAL lock_timeout = '1ms'"} {
		if _, ok := ProjectionForStatement(q); !ok {
			t.Fatal("fixed control statement omitted")
		}
	}
}
func TestHydrationPureAttemptExpiryCannotRenewRollback(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	s.state = 'I'
	h.c.ctx = ctx
	s.queryFn = func(work context.Context, q querySpec, _ []any) ([][][]byte, error) {
		if q.sql == qSession.sql {
			return [][][]byte{{text("aervium_runtime"), text("aervium_runtime"), text("on"), text("on"), text("on"), text("t"), text("hex")}}, nil
		}
		return nil, nil
	}
	out, e := h.c.executeMode(func(work context.Context) error {
		_, e := h.c.read(work, qForeign, 'T', h.args()...)
		if e != nil {
			return e
		}
		h.c.dependencyCancel()
		_, e = h.c.read(work, qForeign, 'T', h.args()...)
		return e
	}, true)
	if !errors.Is(e, ErrCleanup) || out.Commit != NoCommitAttempt {
		t.Fatal("expired page renewed rollback budget")
	}
	for _, q := range s.calls {
		if q == "ROLLBACK" || q == "COMMIT" {
			t.Fatal("SQL after expired dependency")
		}
	}
	uncertain.Lock()
	delete(uncertain.held, h.c.controlState)
	uncertain.Unlock()
}
func TestHydrationPureStateRecordsCanonicalAndTerminal(t *testing.T) {
	state := HydratedState{Control: RestartControl{Binding: Binding{Environment: [16]byte{1}}, ActiveKey: KeyLifetime{ID: [16]byte{2}, Slot: 1}, BootstrapID: principalID(1, 1), BootstrapGeneration: 1, WrappingLifetimes: 1, AllocationFloor: 2, Watermark: UTC{1, 0}}, Audit: durableaudit.Summary{Records: 1}, Endpoint: EndpointMaterial{CA: []byte{1}, Leaf: []byte{2}, Lifetimes: 3, Certificates: 2}}
	copy(state.Control.Binding.Account[:], "123456789012")
	for i := range state.Endpoint.Secrets {
		envelope := make([]byte, 108)
		copy(envelope, "AERVSEC\x00")
		binary.BigEndian.PutUint16(envelope[8:10], 1)
		envelope[10] = 1
		envelope[11] = byte(i + 3)
		envelope[12] = 2
		binary.BigEndian.PutUint32(envelope[28:32], 76)
		state.Endpoint.Secrets[i] = durableendpoint.SecretRow{Binding: durableendpoint.Binding{Environment: state.Control.Binding.Environment, Account: "123456789012"}, RecordID: [16]byte{byte(i + 3)}, WrappingKeyID: [16]byte{2}, Purpose: uint16(i + 3), Slot: 1, EnvelopeContract: 1, PayloadContract: 1, Envelope: envelope}
	}
	iterator := state.Iterator()
	a := NewStateAssembler()
	var records []StateRecord
	for {
		r, ok, e := iterator.Next()
		if e != nil {
			t.Fatal(e)
		}
		if !ok {
			break
		}
		records = append(records, r)
		if a.Add(r) != nil {
			t.Fatal("roundtrip shape rejected")
		}
	}
	got, e := a.Finish()
	if e != nil || got.Control.Binding != state.Control.Binding {
		t.Fatal("roundtrip failed")
	}
	for _, bad := range []StateRecord{{StateControl, append([]byte(" "), records[0].Payload...)}, {StateControl, []byte(`{"unknown":1}`)}, {99, []byte(`{}`)}} {
		assembler := NewStateAssembler()
		if assembler.Add(bad) == nil {
			t.Fatal("malformed state record accepted")
		}
		if _, e = assembler.Finish(); e == nil {
			t.Fatal("failed assembler returned material")
		}
	}
	a = NewStateAssembler()
	for _, r := range records {
		if a.Add(r) != nil {
			t.Fatal("valid record rejected")
		}
	}
	if a.Add(records[0]) == nil {
		t.Fatal("trailing record accepted")
	}
	if _, e = a.Finish(); e == nil {
		t.Fatal("ignored trailing failure became successful")
	}
	b, _ := json.Marshal(strings.Repeat("x", MaxStateRecordBytes))
	a = NewStateAssembler()
	if a.Add(StateRecord{StateControl, b}) == nil {
		t.Fatal("oversized payload accepted")
	}
}

func TestHydrationPurePrintableIdentityPathsAndRoleDuration(t *testing.T) {
	for _, path := range []string{"/star*/", "/why?/", "/"} {
		if !originalARN("arn:aws:iam::123456789012:user"+path+"name", "123456789012", 1) {
			t.Fatal("admitted printable identity path refused")
		}
	}
	for _, arn := range []string{"arn:aws:iam::123456789012:user/no-space name", "arn:aws:iam::999999999999:user/name", "arn:aws:iam::123456789012:role/name"} {
		if originalARN(arn, "123456789012", 1) {
			t.Fatal("foreign/malformed original ARN admitted")
		}
	}
	h, ctx, s := hydrationFixture(t)
	role := principalID(2, 1)
	id := "ASIAAAAAAAAAAAAAAAAA"
	h.principals[role] = 0
	h.state.Principals = []Principal{{ID: role, Kind: 2, MaxSessionSeconds: 3600}}
	h.objects[id] = lifetime{kind: 4, generation: 2, secret: [16]byte{3}}
	row := boundRow(h, text(id), text("4"), text(role), text("2"), text("1"), nil, text("old-session"), byteaText(make([]byte, 32)), text("10"), text("0"), text("7210"), text("0"))
	s.queryFn = func(_ context.Context, _ querySpec, args []any) ([][][]byte, error) {
		if args[3].(string) == "" {
			return [][][]byte{row}, nil
		}
		return nil, nil
	}
	if h.liveCredentials(ctx) == nil {
		t.Fatal("session exceeds immutable role maximum")
	}
}

func TestHydrationPureBindingDiscoveryOriginalAnchor(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	s.state = 'I'
	s.queryFn = func(_ context.Context, q querySpec, _ []any) ([][][]byte, error) {
		switch q.sql {
		case qSession.sql:
			return [][][]byte{{text("aervium_runtime"), text("aervium_runtime"), text("on"), text("on"), text("on"), text("t"), text("hex")}}, nil
		case qAnchor.sql:
			return [][][]byte{boundRow(h, text("1"))}, nil
		case qManifest.sql:
			r := make([][]byte, 16)
			for i := range r {
				r[i] = text("1")
			}
			r[15] = text(`\x3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8`)
			return [][][]byte{r}, nil
		}
		t.Fatal("unexpected discovery query")
		return nil, nil
	}
	b, out, e := discoverWriterBinding(ctx, s, h.c.binding.Account)
	if e != nil || out.Commit != Committed || b != h.c.binding {
		t.Fatal("fixed discovery failed")
	}
	anchor, manifest := -1, -1
	for i, q := range s.calls {
		if q == qAnchor.sql {
			anchor = i
		}
		if q == qManifest.sql {
			manifest = i
		}
	}
	if anchor < 0 || manifest <= anchor {
		t.Fatal("manifest before original anchor")
	}
	s.state = 'I'
	old := s.queryFn
	s.queryFn = func(ctx context.Context, q querySpec, args []any) ([][][]byte, error) {
		r, e := old(ctx, q, args)
		if q.sql == qAnchor.sql {
			r[0][0] = byteaText(make([]byte, 16))
		}
		return r, e
	}
	if _, _, e = discoverWriterBinding(ctx, s, h.c.binding.Account); e == nil {
		t.Fatal("zero database environment admitted")
	}
}

func TestHydrationPureMaximumRoleRecord(t *testing.T) {
	// Large admitted semantic quota, printable paths and optional description,
	// including characters encoding/json's default HTML escaping expands sixfold.
	account := "123456789012"
	path := "/" + strings.Repeat("<", 510) + "/"
	arn := "arn:aws:iam::" + account + ":user" + path + "n"
	var resources []string
	for len(resources) < 17 {
		resources = append(resources, arn)
	}
	source := struct {
		Version   string
		Statement []map[string]any
	}{"2012-10-17", []map[string]any{{"Effect": "Allow", "Action": "iam:GetUser", "Resource": resources}}}
	raw, e := canonicalJSON(source)
	if e != nil {
		t.Fatal(e)
	}
	doc, e := policy.Parse(string(raw), account)
	if e != nil || doc.Size > 10240 || doc.Size < 9000 {
		t.Fatal("test must approach admitted role aggregate quota")
	}
	desc := strings.Repeat("<", 1000)
	p := Principal{ID: principalID(2, 1), Kind: 2, Generation: 1, Name: strings.Repeat("n", 64), Path: path, ARN: "arn:aws:iam::" + account + ":role" + path + strings.Repeat("n", 64), Description: &desc, MaxSessionSeconds: 43200, Policies: []InlinePolicy{{Name: strings.Repeat("p", 128), Document: doc}}}
	trustSource := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Condition":{"StringEquals":{"sts:ExternalId":["` + strings.Repeat("X", 900) + `","` + strings.Repeat("Y", 900) + `"]}}}}`
	trust, e := policy.ParseTrust(trustSource, account, func(string) (string, bool) { return "", false })
	if e != nil || trust.Size > 2048 || trust.Size < 1900 {
		t.Fatal("maximum-role vector needs near2KiB admitted trust")
	}
	p.Trust = trust
	s := HydratedState{Principals: []Principal{p}}
	i := s.Iterator()
	if _, _, e = i.Next(); e != nil {
		t.Fatal(e)
	}
	r, ok, e := i.Next()
	if e != nil || !ok || r.Kind != StatePrincipal || len(r.Payload) > MaxStateRecordBytes || bytes.Contains(r.Payload, []byte(`\u003c`)) {
		t.Fatal("legal role quota rejected or HTML-expanded")
	}
}

func TestHydrationPurePrincipalPolicyRowsAndNullability(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	id := principalID(1, 1)
	arn := "arn:aws:iam::123456789012:user/star*/user"
	h.objects[id] = lifetime{kind: 1, generation: 1, arn: sha256.Sum256([]byte(arn))}
	principal := boundRow(h, text(id), text("1"), text("1"), text("user"), text("/star*/"), text("1"), text("0"), nil, nil, nil, nil, nil, nil)
	raw := []byte(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}}`)
	doc, e := policy.Parse(string(raw), "123456789012")
	if e != nil {
		t.Fatal(e)
	}
	s.queryFn = func(_ context.Context, q querySpec, args []any) ([][][]byte, error) {
		switch q.sql {
		case qPrincipals.sql:
			if args[2].(int32) == 0 {
				return [][][]byte{principal}, nil
			}
			return nil, nil
		case qBindingCount.sql:
			return [][][]byte{{text("0")}}, nil
		case qPolicies.sql:
			if args[2].(int32) == 0 {
				return [][][]byte{boundRow(h, text(id), text("1"), text("read"), text("1"), byteaText(raw), text(strconv.Itoa(doc.Size)), text("1"))}, nil
			}
			return nil, nil
		}
		t.Fatal("unexpected statement")
		return nil, nil
	}
	if h.livePrincipals(ctx) != nil || h.policies(ctx) != nil || len(h.state.Principals) != 1 || h.state.Principals[0].ARN != arn || len(h.state.Principals[0].Policies) != 1 {
		t.Fatal("principal/policy hydration failed")
	}
	// NULL is preserved until kind-specific checks; empty description on a user
	// is not equivalent to SQL NULL and must not pass the role/user union.
	h.principals = make(map[string]int)
	h.state.Principals = nil
	principal[9] = []byte{}
	if h.livePrincipals(ctx) == nil {
		t.Fatal("NULL/empty union confused")
	}
}
func TestHydrationPureAuditStreamingMembershipAndTime(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	h.state.Control.Watermark = UTC{2000000000, 0}
	principal := "AIDAAAAAAAAAAAAAAAAAA"
	resource := "AIDABBBBBBBBBBBBBBBBB"
	h.objects[principal] = lifetime{kind: 1}
	h.objects[resource] = lifetime{kind: 1}
	literal := `{"format":"aervium-audit","version":1,"environment_id":"01000000000000000000000000000000","event_id":"22222222222222222222222222222222","sequence":"1","time_seconds":"1791820800","time_nanoseconds":"000000001","request_id":"33333333333333333333333333333333","service":"iam","action":"GetUser","account":"123456789012","principal_id":"AIDAAAAAAAAAAAAAAAAAA","result":"success","code":"","resource_id":"AIDABBBBBBBBBBBBBBBBB","phase":"result","latency_us":"42"}` + "\n"
	var event [16]byte
	for i := range event {
		event[i] = 0x22
	}
	s.queryFn = func(_ context.Context, q querySpec, args []any) ([][][]byte, error) {
		switch q.sql {
		case qAuditState.sql:
			return [][][]byte{boundRow(h, text("1"), generation(1), generation(0), text("1"), text(strconv.Itoa(len(literal))))}, nil
		case qAuditEvents.sql:
			if binary.BigEndian.Uint64(args[2].([]byte)) == 0 {
				return [][][]byte{boundRow(h, generation(1), byteaText(event[:]), text("1"), byteaText([]byte(literal)), text(strconv.Itoa(len(literal))))}, nil
			}
			return nil, nil
		case qAuditIDs.sql:
			if bytes.Equal(args[2].([]byte), make([]byte, 16)) {
				return [][][]byte{boundRow(h, byteaText(event[:]))}, nil
			}
			return nil, nil
		}
		t.Fatal("unexpected statement")
		return nil, nil
	}
	if h.audit(ctx) != nil || h.state.Audit.Records != 1 || h.state.Audit.PendingRecords != 1 {
		t.Fatal("complete audit stream failed")
	}
	delete(h.objects, resource)
	if h.audit(ctx) == nil {
		t.Fatal("missing historical resource admitted")
	}
	h.objects[resource] = lifetime{kind: 1}
	h.state.Control.Watermark = UTC{1, 0}
	if h.audit(ctx) == nil {
		t.Fatal("event beyond durable time admitted")
	}
}
func TestHydrationPureStreamingDependencyBudgetAndSetRefresh(t *testing.T) {
	h, ctx, s := hydrationFixture(t)
	s.state = 'I'
	var sets int
	var firstDeadline time.Time
	s.queryFn = func(work context.Context, q querySpec, _ []any) ([][][]byte, error) {
		d, ok := work.Deadline()
		outer, _ := ctx.Deadline()
		if !ok || !d.Before(outer) || time.Until(d) > 5*time.Second {
			t.Fatal("dependency deadline renewed original or exceeds5s")
		}
		if q.sql == qSession.sql {
			return [][][]byte{{text("aervium_runtime"), text("aervium_runtime"), text("on"), text("on"), text("on"), text("t"), text("hex")}}, nil
		}
		if firstDeadline.IsZero() {
			firstDeadline = d
		} else if !d.After(firstDeadline) {
			t.Fatal("ordinary completed page did not obtain its own attempt")
		}
		return nil, nil
	}
	s.execFn = func(work context.Context, q string) (string, error) {
		switch q {
		case beginSQL:
			s.state = 'T'
			return "BEGIN", nil
		case "COMMIT":
			s.state = 'I'
			return "COMMIT", nil
		case "ROLLBACK":
			s.state = 'I'
			return "ROLLBACK", nil
		}
		sets++
		return "SET", nil
	}
	out, e := h.c.executeMode(func(work context.Context) error {
		if _, e := h.c.read(work, qObjects, 'T', h.args(int32(0))...); e != nil {
			return e
		}
		_, e := h.c.read(work, qObjects, 'T', h.args(int32(0))...)
		return e
	}, true)
	if e != nil || out.Commit != Committed || sets != 8 {
		t.Fatal("bounded query+commit timeout refresh missing")
	}
}

func (s *hydrationSession) arguments(q querySpec, args []any) {
	s.t.Helper()
	max := 0
	seen := make(map[int]bool)
	for _, m := range placeholders.FindAllStringSubmatch(q.sql, -1) {
		n, _ := strconv.Atoi(m[1])
		if n > max {
			max = n
		}
		seen[n] = true
	}
	if len(args) != max || len(seen) != max {
		s.t.Fatal("fixed hydration placeholder count mismatch")
	}
	envArgs := false
	switch q.sql {
	case qForeign.sql, qObjects.sql, qPrincipals.sql, qPolicies.sql, qBindings.sql, qCredentials.sql, qSecrets.sql, qEndpointLifetimes.sql, qCertificates.sql, qIssuerCertificate.sql, qEndpointSecrets.sql, qAuditEvents.sql, qAuditIDs.sql, qHistoryFloor.sql:
		envArgs = true
	}
	if envArgs {
		env, a := args[0].([]byte)
		account, b := args[1].([]byte)
		if !a || !b || !bytes.Equal(env, s.binding.Environment[:]) || !bytes.Equal(account, s.binding.Account[:]) {
			s.t.Fatal("query context argument mismatch")
		}
	}
	check := func(index int, kind string) {
		s.t.Helper()
		ok := false
		switch kind {
		case "int32":
			_, ok = args[index].(int32)
		case "string":
			_, ok = args[index].(string)
		case "bytes8":
			b, yes := args[index].([]byte)
			ok = yes && len(b) == 8
		case "bytes16":
			b, yes := args[index].([]byte)
			ok = yes && len(b) == 16
		}
		if !ok {
			s.t.Fatal("fixed query argument type mismatch")
		}
	}
	switch q.sql {
	case qObjects.sql, qEndpointLifetimes.sql:
		check(2, "int32")
	case qPrincipals.sql:
		check(2, "int32")
		check(3, "int32")
	case qPolicies.sql:
		check(2, "int32")
		check(3, "string")
		check(4, "string")
	case qBindings.sql:
		check(2, "string")
		check(3, "int32")
	case qCredentials.sql:
		check(2, "int32")
		check(3, "string")
	case qSecrets.sql:
		check(2, "string")
	case qCertificates.sql:
		check(2, "int32")
		check(3, "bytes16")
	case qIssuerCertificate.sql, qEndpointSecrets.sql, qAuditIDs.sql:
		check(2, "bytes16")
	case qAuditEvents.sql:
		check(2, "bytes8")
	case qBootstrap.sql:
		check(0, "string")
	}
}

func TestHydrationPureFullLoaderRefusesIncompleteEndpointWithoutReseed(t *testing.T) {
	c, old, _ := pureFixture(t, false)
	s := &hydrationSession{t: t, binding: old.binding, state: 'I'}
	c.session = s
	s.queryFn = func(_ context.Context, q querySpec, args []any) ([][][]byte, error) {
		if rows, ok := old.rows[q.sql]; ok {
			return rows, nil
		}
		switch q.sql {
		case qForeign.sql:
			r := make([][]byte, 17)
			for i := range r {
				r[i] = text("f")
			}
			return [][][]byte{r}, nil
		case qObjects.sql:
			if args[2].(int32) == 0 {
				return [][][]byte{{byteaText(old.binding.Environment[:]), byteaText(old.binding.Account[:]), text(old.bootstrap), text("1"), text("1"), generation(^uint64(0)), nil, text("arn:aws:iam::" + string(old.binding.Account[:]) + ":user/deleted-bootstrap")}}, nil
			}
			return nil, nil
		case qBindingCount.sql:
			return [][][]byte{{text("0")}}, nil
		case qPrincipals.sql, qPolicies.sql, qCredentials.sql, qSecrets.sql, qEndpointActive.sql:
			return nil, nil
		}
		t.Fatal("unexpected full loader query")
		return nil, nil
	}
	state, out, e := c.LoadState()
	if e != ErrRejected || out.Commit != RolledBack || state.Control.Binding != (Binding{}) {
		t.Fatal("incomplete endpoint material became admitted state")
	}
	anchor, endpoint := -1, -1
	for i, q := range s.calls {
		if q == qAnchor.sql {
			anchor = i
		}
		if q == qEndpointActive.sql {
			endpoint = i
		}
		if strings.HasPrefix(q, "INSERT") || q == "COMMIT" {
			t.Fatal("loader reseeded or committed incomplete state")
		}
	}
	if anchor < 0 || endpoint <= anchor {
		t.Fatal("full original-anchor pipeline not exercised")
	}
}
