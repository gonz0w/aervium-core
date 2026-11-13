// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"context"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/policy"
)

// Metadata and fixed SQL/fake sessions only. No credential parsing, crypto,
// pgx connection, native source, filesystem, worker or child is executed.
func mutationFixture(t *testing.T) *hydration {
	h, _, _ := hydrationFixture(t)
	user, role := principalID(1, 1), principalID(2, 2)
	key := "AK" + "IA" + strings.Repeat("A", 16)
	h.state.Principals = []Principal{{ID: user, Kind: 1, Generation: 1, Name: "alice", Path: "/", ARN: "arn:aws:iam::123456789012:user/alice"}, {ID: role, Kind: 2, Generation: 2, Name: "reader", Path: "/", ARN: "arn:aws:iam::123456789012:role/reader", MaxSessionSeconds: 3600}}
	h.principals = map[string]int{user: 0, role: 1}
	h.principalSlots = map[string]uint16{user: 1, role: 1}
	h.state.Credentials = []Credential{{ID: key, OwnerID: user, Kind: 3, Generation: 3, Status: "Active"}}
	h.credentials = map[string]int{key: 0}
	h.credentialSlots = map[string]uint16{key: 1}
	h.policySlots = map[string]uint16{}
	h.objects[user] = lifetime{kind: 1, generation: 1, slot: 1}
	h.objects[role] = lifetime{kind: 2, generation: 2, slot: 2}
	h.objects[key] = lifetime{kind: 3, generation: 3, slot: 3}
	return h
}
func mutationBase(h *hydration) MutationInput {
	return MutationInput{ActorID: h.state.Principals[0].ID, ActorCredentialID: h.state.Credentials[0].ID}
}
func mutationTrust() string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRole"}}`
}
func mutationPolicy() string {
	return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}}`
}
func TestRuntimeIAMPureAllThirteenPlans(t *testing.T) {
	actions := []string{"CreateUser", "CreateRole", "DeleteUser", "DeleteRole", "PutUserPolicy", "PutRolePolicy", "DeleteUserPolicy", "DeleteRolePolicy", "UpdateAssumeRolePolicy", "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "AssumeRole"}
	for _, action := range actions {
		t.Run(action, func(t *testing.T) {
			h := mutationFixture(t)
			in := mutationBase(h)
			user, role := h.state.Principals[0].ID, h.state.Principals[1].ID
			switch action {
			case "CreateUser":
				in.Name = "newuser"
				in.Path = "/team/"
			case "CreateRole":
				in.Name = "newrole"
				in.Path = "/team/"
				in.MaxSessionSeconds = 3600
				in.Document = mutationTrust()
			case "DeleteUser":
				in.TargetID = user
				h.state.Credentials = nil
				h.credentials = map[string]int{} // retain separate actor
				actor := Principal{ID: principalID(1, 4), Kind: 1}
				h.principals[actor.ID] = len(h.state.Principals)
				h.state.Principals = append(h.state.Principals, actor)
				in.ActorID = actor.ID
				h.state.Credentials = []Credential{{ID: in.ActorCredentialID, OwnerID: actor.ID, Kind: 3, Status: "Active"}}
				h.credentials[in.ActorCredentialID] = 0
			case "DeleteRole":
				in.TargetID = role
			case "PutUserPolicy", "DeleteUserPolicy":
				in.TargetID = user
				in.PolicyName = "read"
			case "PutRolePolicy", "DeleteRolePolicy":
				in.TargetID = role
				in.PolicyName = "read"
			case "UpdateAssumeRolePolicy":
				in.TargetID = role
				in.Document = mutationTrust()
			case "CreateAccessKey":
				in.TargetID = user
			case "UpdateAccessKey", "DeleteAccessKey":
				in.TargetID = user
				in.CredentialID = in.ActorCredentialID
				if action == "UpdateAccessKey" {
					in.Status = "Inactive"
				}
			case "AssumeRole":
				in.TargetID = role
				in.SessionName = "console"
				in.DurationSeconds = 900
			}
			if strings.HasPrefix(action, "Put") {
				in.Document = mutationPolicy()
			}
			if strings.HasPrefix(action, "Delete") && strings.HasSuffix(action, "Policy") {
				d, e := policy.Parse(mutationPolicy(), "123456789012")
				if e != nil {
					t.Fatal(e)
				}
				i := h.principals[in.TargetID]
				h.state.Principals[i].Policies = []InlinePolicy{{Name: "read", Document: d}}
				h.policySlots[in.TargetID+"\x00read"] = 3
			}
			p, e := buildMutationPlan(h, action, in, UTC{Seconds: 2000})
			if e != nil || p == nil {
				t.Fatalf("plan %v", e)
			}
			if p.historySlot != 0 && p.historySlot != 4 {
				t.Fatal("history slot not first free immutable slot")
			}
			extra := in
			extra.SessionName = "ignored"
			if action == "AssumeRole" {
				extra.PolicyName = "ignored"
			}
			if _, e = buildMutationPlan(h, action, extra, UTC{Seconds: 2000}); e == nil {
				t.Fatal("ignored extra field")
			}
		})
	}
}
func TestRuntimeIAMPureLimitsHistoryAndImmutableTrust(t *testing.T) {
	h := mutationFixture(t)
	in := mutationBase(h)
	in.Name = "ALICE"
	in.Path = "/"
	if _, e := buildMutationPlan(h, "CreateUser", in, UTC{Seconds: 2000}); e == nil {
		t.Fatal("casefold name reuse")
	}
	in.Name = "new"
	h.state.Control.AllocationFloor = math.MaxUint64
	if _, e := buildMutationPlan(h, "CreateUser", in, UTC{Seconds: 2000}); e == nil {
		t.Fatal("floor overflow")
	}
	h.state.Control.AllocationFloor = 99
	// A deleted name is not rebound: the original raw ARN can only bind a live
	// user on a new write, while deleting it never deletes its lifetime row.
	raw := strings.Replace(mutationTrust(), "arn:aws:iam::123456789012:root", h.state.Principals[0].ARN, 1)
	_, bindings, e := newTrustBindings(h, raw)
	if e != nil || bindings[0].id != h.state.Principals[0].ID {
		t.Fatal("original immutable binding")
	}
	h.state.Principals = h.state.Principals[1:]
	if _, _, e = newTrustBindings(h, raw); e == nil {
		t.Fatal("deleted ARN rebound")
	}
	h = mutationFixture(t)
	in = mutationBase(h)
	in.TargetID = h.state.Principals[0].ID
	if _, e = buildMutationPlan(h, "DeleteUser", in, UTC{Seconds: 2000}); e == nil {
		t.Fatal("key child deletion conflict")
	}
	h.state.Credentials[0].Status = "Inactive"
	if mutationActor(h, in, UTC{Seconds: 2000}) == nil {
		t.Fatal("inactive actor")
	}
}

type mutationSQLSession struct {
	*fakeSession
	sqls   []string
	values [][]any
	bad    string
	counts map[string]uint64
}

func (s *mutationSQLSession) exec(ctx context.Context, q string, args ...any) (string, error) {
	p, ok := mutationProjection(q)
	if !ok && q != freshObjectSQL {
		return s.fakeSession.exec(ctx, q, args...)
	}
	if q == freshObjectSQL {
		p = Projection{CommandTag: "INSERT 0 1"}
	}
	s.arguments(q, args)
	s.sqls = append(s.sqls, q)
	s.values = append(s.values, append([]any(nil), args...))
	if s.bad == q {
		return "UPDATE 0", nil
	}
	return p.CommandTag, nil
}
func (s *mutationSQLSession) arguments(q string, args []any) {
	s.t.Helper()
	max := 0
	seen := map[int]bool{}
	for _, m := range placeholders.FindAllStringSubmatch(q, -1) {
		n, _ := strconv.Atoi(m[1])
		seen[n] = true
		if n > max {
			max = n
		}
	}
	if len(args) != max || len(seen) != max || !bytes.Equal(args[0].([]byte), s.binding.Environment[:]) || !bytes.Equal(args[1].([]byte), s.binding.Account[:]) {
		s.t.Fatal("fixed SQL placeholder/context drift")
	}
}
func (s *mutationSQLSession) query(ctx context.Context, q querySpec, args ...any) ([][][]byte, error) {
	if n, ok := s.counts[q.sql]; ok {
		s.arguments(q.sql, args)
		s.sqls = append(s.sqls, q.sql)
		s.values = append(s.values, append([]any(nil), args...))
		return [][][]byte{pureRow(strconv.FormatUint(n, 10))}, nil
	}
	return s.fakeSession.query(ctx, q, args...)
}
func TestRuntimeIAMPureFixedDMLOrderAndHistoryPreservation(t *testing.T) {
	for _, action := range []string{"CreateUser", "DeleteRole", "DeleteAccessKey", "UpdateAssumeRolePolicy", "AssumeRole"} {
		t.Run(action, func(t *testing.T) {
			c, base, _ := runtimeFixture(t)
			stageRuntime(c, base)
			h := mutationFixture(t)
			h.c = c
			c.runtimeRead.snapshot = h
			c.runtimeRead.action = action
			s := &mutationSQLSession{fakeSession: base.fakeSession, counts: map[string]uint64{qMutationDeleteRoleSecrets.sql: 2, qMutationDeleteRoleSessions.sql: 2, qMutationDeleteBindings.sql: 1, qMutationSweepSecrets.sql: 1, qMutationSweepSessions.sql: 1}}
			c.session = s
			in := mutationBase(h)
			in.TargetID = h.state.Principals[1].ID
			in.Name = "new"
			in.Path = "/"
			in.SessionName = "console"
			p := &mutationPlan{input: in, kind: 2, slot: 2, historySlot: 4, sweepAt: UTC{Seconds: 2000}, roleSessions: 2, oldBindings: 1, expired: 1, bindings: []plannedBinding{{slot: 1, arn: "arn:aws:iam::123456789012:root", root: true}}}
			proposal := &AllocationProposal{PublicID: principalID(1, 100), Generation: 100, Issued: UTC{Seconds: 2000}, Expires: UTC{Seconds: 2900}, SecretRecordID: [16]byte{7}}
			switch action {
			case "CreateUser":
				p.kind = 1
			case "DeleteRole", "DeleteAccessKey", "UpdateAssumeRolePolicy":
				p.historySlot = 0
			case "AssumeRole":
				p.kind = 4
			}
			if e := c.applyMutation(p, proposal, []byte{1}); e != nil {
				t.Fatal(e)
			}
			for _, sql := range s.sqls {
				if strings.Contains(sql, "DELETE FROM aervium_identity.object_lifetime") || strings.Contains(sql, "UPDATE aervium_identity.object_lifetime") || sql == "COMMIT" {
					t.Fatal("immutable registry mutation or premature commit")
				}
			}
			want := map[string][]string{"CreateUser": {freshObjectSQL, mutationFloorSQL, mutationUserSQL}, "DeleteRole": {qMutationDeleteRoleSecrets.sql, qMutationDeleteRoleSessions.sql, qMutationDeleteBindings.sql, mutationDeletePrincipalSQL}, "DeleteAccessKey": {mutationDeleteCiphertextSQL, mutationDeleteKeySQL}, "UpdateAssumeRolePolicy": {qMutationDeleteBindings.sql, mutationUpdateTrustSQL, mutationBindingSQL}, "AssumeRole": {freshObjectSQL, mutationFloorSQL, qMutationSweepSecrets.sql, qMutationSweepSessions.sql, mutationSessionSQL, mutationCiphertextSQL}}[action]
			if !reflect.DeepEqual(s.sqls, want) {
				t.Fatal("child-before-parent/fixed DML order")
			}
			if action == "AssumeRole" && (s.values[2][2] != p.sweepAt.Seconds || s.values[2][3] != p.sweepAt.Nanoseconds) {
				t.Fatal("sweep used renewed cutoff")
			}
		})
	}
}
func TestRuntimeIAMPureProposalRefusalAndTimeFault(t *testing.T) {
	for _, mode := range []string{"collision", "watermarkfault"} {
		t.Run(mode, func(t *testing.T) {
			c, f, _ := runtimeFixture(t)
			stageRuntime(c, f)
			h := mutationFixture(t)
			h.c = c
			r := c.runtimeRead
			r.iam = true
			r.mutation = true
			r.snapshot = h
			r.plan = &mutationPlan{kind: 1, historySlot: 4}
			f.rows[qWatermark.sql] = [][][]byte{pureRow(string(byteaText(c.binding.Environment[:])), string(byteaText(c.binding.Account[:])), "2000", "0")}
			proposal := AllocationProposal{PublicID: principalID(1, 100), Generation: 100, Issued: UTC{Seconds: 2000}}
			if mode == "collision" {
				proposal.PublicID = principalID(1, 100)
				h.objects[proposal.PublicID] = lifetime{kind: 1, generation: 100}
			} else {
				f.errors[qWatermark.sql] = errors.New("synthetic transport fault")
			}
			_, e := c.ProposeMutation(proposal)
			var business *MutationError
			if mode == "collision" {
				if !errors.As(e, &business) || c.failed || !r.refused {
					t.Fatal("known business refusal lost")
				}
			} else if errors.As(e, &business) || !c.failed {
				t.Fatal("SQL uncertainty downgraded to business refusal")
			}
		})
	}
}

// Prepared tail tests intentionally start after the production full reread: they
// verify the actual final watermark/actor/pair/audit/COMMIT boundary, not a claim
// that a positive installed certificate/SQL fixture has run.
type mutationPairSession struct{ *runtimeSession }

func (s *mutationPairSession) exec(ctx context.Context, q string, args ...any) (string, error) {
	if q != runtimeExportSQL {
		return s.runtimeSession.exec(ctx, q, args...)
	}
	if len(args) != 8 || args[3].(int32) != 2 || args[6].(int32) != 0 || args[4].(int64) < 1 || args[7].(int64) != 0 {
		s.t.Fatal("fixed pair counter arguments")
	}
	s.calls = append(s.calls, q)
	return "UPDATE 1", nil
}
func TestRuntimeIAMPurePreparedCommitFreshTimeAndExpiry(t *testing.T) {
	for _, mode := range []string{"ok", "changedEvent", "changedResource", "expiredActor", "expiredNewSession", "watermarkMismatch", "lateCommit", "repeatedEnvelope"} {
		t.Run(mode, func(t *testing.T) {
			c, f, cancel := runtimeFixture(t)
			stageRuntime(c, f)
			h := mutationFixture(t)
			h.c = c
			r := c.runtimeRead
			r.iam = true
			r.mutation = true
			r.action = "DeleteRole"
			r.service = "iam"
			r.snapshot = h
			in := mutationBase(h)
			in.TargetID = h.state.Principals[1].ID
			r.plan = &mutationPlan{input: in, kind: 2}
			c.session = &mutationPairSession{f}
			var records [2]durableaudit.Record
			for i := range records {
				records[i] = durableaudit.Record{Binding: durableaudit.Binding{Environment: c.binding.Environment, Account: string(c.binding.Account[:])}, EventID: [16]byte{byte(i + 1)}, RequestID: [16]byte{3}, Time: durableaudit.UTC{Seconds: 2000}, Service: "iam", Action: "DeleteRole", PrincipalID: in.ActorID, ResourceID: in.TargetID, Phase: "attempt", Result: "attempt"}
				if i == 1 {
					records[i].Phase = "result"
					records[i].Result = "success"
				}
			}
			old := records
			r.prepared = &old
			completion := MutationCompletion{Time: UTC{Seconds: 2001}, Records: records}
			for i := range completion.Records {
				completion.Records[i].Time.Seconds = 2001
				completion.Records[i].LatencyUS = 2
			}
			f.rows[qWatermark.sql][0][2] = []byte("2001")
			switch mode {
			case "changedEvent":
				completion.Records[1].EventID[0] = 9
			case "changedResource":
				completion.Records[0].ResourceID = ""
			case "expiredActor":
				h.state.Credentials[0].Kind = 4
				h.state.Credentials[0].OwnerID = h.state.Principals[1].ID
				h.state.Credentials[0].Status = ""
				h.state.Credentials[0].Expires = UTC{Seconds: 2001}
				r.plan.input.ActorID = h.state.Principals[1].ID
			case "expiredNewSession":
				r.plan.kind = 4
				r.proposal = &AllocationProposal{Expires: UTC{Seconds: 2001}}
			case "watermarkMismatch":
				f.rows[qWatermark.sql][0][2] = []byte("2002")
			case "lateCommit":
				f.hook = func(q string) {
					if q == "COMMIT" {
						cancel()
					}
				}
			case "repeatedEnvelope":
				completion.Envelope = []byte{1}
			}
			out, e := c.CommitMutation(completion)
			if mode == "ok" {
				if e != nil || out.Commit != Committed {
					t.Fatal("fresh exact commit refused")
				}
			} else {
				if e == nil {
					t.Fatal("final-stage fault accepted")
				}
				if mode == "lateCommit" && out.Commit != Committed {
					t.Fatal("positive late acknowledgment knowledge lost")
				}
			}
			if mode != "ok" && mode != "lateCommit" {
				for _, q := range f.calls {
					if q == "COMMIT" || q == freshAuditSQL {
						t.Fatal("expired or substituted pair became durable")
					}
				}
			}
			before := len(f.calls)
			if _, e = c.CommitMutation(completion); e == nil || len(f.calls) != before {
				t.Fatal("copied final stage replayed")
			}
		})
	}
}
func TestRuntimeIAMPureUnknownRequestIDAndNoRetry(t *testing.T) {
	h := mutationFixture(t)
	in := mutationBase(h)
	in.TargetID = h.state.Principals[0].ID
	in.CredentialID = strings.Repeat("X", 128)
	if !MutationShape(in) {
		t.Fatal("valid public request bound refused")
	}
	_, e := buildMutationPlan(h, "DeleteAccessKey", in, UTC{Seconds: 2000})
	var denied *MutationError
	if !errors.As(e, &denied) || denied.Code != "NoSuchEntity" {
		t.Fatal("unknown public ID is not business refusal")
	}
	c, f, _ := runtimeFixture(t)
	stageRuntime(c, f)
	c.runtimeRead.iam = true
	c.runtimeRead.mutation = true
	c.runtimeRead.action = "DeleteAccessKey"
	c.runtimeRead.snapshot = h
	if _, e = c.PlanMutation(in); !errors.As(e, &denied) || c.failed {
		t.Fatal("known refusal poisoned original")
	}
	before := len(f.calls)
	if _, e = c.PlanMutation(in); e == nil {
		t.Fatal("refusal retried")
	}
	for _, q := range f.calls[before:] {
		if q != "ROLLBACK" {
			t.Fatal("replayed SQL after business refusal")
		}
	}
}

func TestRuntimeIAMPureQuotaSlotsAndReadClone(t *testing.T) {
	t.Run("liveUserQuota", func(t *testing.T) {
		h := mutationFixture(t)
		for i := 2; i <= 100; i++ {
			h.state.Principals = append(h.state.Principals, Principal{Kind: 1, Name: strconv.Itoa(i)})
		}
		in := mutationBase(h)
		in.Name = "new"
		in.Path = "/"
		if _, e := buildMutationPlan(h, "CreateUser", in, UTC{Seconds: 2000}); e == nil {
			t.Fatal("101st user admitted")
		}
	})
	t.Run("historyQuota", func(t *testing.T) {
		h := mutationFixture(t)
		for len(h.objects) < 65536 {
			h.objects[strconv.Itoa(len(h.objects))] = lifetime{}
		}
		in := mutationBase(h)
		in.Name = "new"
		in.Path = "/"
		if _, e := buildMutationPlan(h, "CreateUser", in, UTC{Seconds: 2000}); e == nil {
			t.Fatal("history exhausted before entropy")
		}
	})
	t.Run("keySlotAndQuota", func(t *testing.T) {
		h := mutationFixture(t)
		in := mutationBase(h)
		in.TargetID = h.state.Principals[0].ID
		p, e := buildMutationPlan(h, "CreateAccessKey", in, UTC{Seconds: 2000})
		if e != nil || p.slot != 2 {
			t.Fatal("live key slot reuse")
		}
		other := h.state.Credentials[0]
		other.ID = "AK" + "IA" + strings.Repeat("B", 16)
		h.credentialSlots[other.ID] = 2
		h.state.Credentials = append(h.state.Credentials, other)
		if _, e = buildMutationPlan(h, "CreateAccessKey", in, UTC{Seconds: 2000}); e == nil {
			t.Fatal("third key admitted")
		}
	})
	t.Run("policyQuotaAggregateAndReplacement", func(t *testing.T) {
		h := mutationFixture(t)
		in := mutationBase(h)
		in.TargetID = h.state.Principals[0].ID
		in.PolicyName = "new"
		in.Document = mutationPolicy()
		h.state.Principals[0].Policies = []InlinePolicy{{Name: "old", Document: policy.Document{Size: 2048}}}
		h.policySlots[in.TargetID+"\x00old"] = 3
		if _, e := buildMutationPlan(h, "PutUserPolicy", in, UTC{Seconds: 2000}); e == nil {
			t.Fatal("aggregate exceeded")
		}
		in.PolicyName = "old"
		p, e := buildMutationPlan(h, "PutUserPolicy", in, UTC{Seconds: 2000})
		if e != nil || !p.replacing || p.slot != 3 {
			t.Fatal("replacement changed slot or counted old size twice")
		}
		in.PolicyName = "new"
		h.state.Principals[0].Policies = nil
		for i := 1; i <= 10; i++ {
			name := strconv.Itoa(i)
			h.state.Principals[0].Policies = append(h.state.Principals[0].Policies, InlinePolicy{Name: name})
			h.policySlots[in.TargetID+"\x00"+name] = uint16(i)
		}
		if _, e = buildMutationPlan(h, "PutUserPolicy", in, UTC{Seconds: 2000}); e == nil {
			t.Fatal("eleventh inline policy")
		}
	})
	t.Run("sessionQuotaAndSweepSlot", func(t *testing.T) {
		h := mutationFixture(t)
		in := mutationBase(h)
		in.TargetID = h.state.Principals[1].ID
		in.SessionName = "console"
		in.DurationSeconds = 900
		for i := 1; i <= 1000; i++ {
			id := strconv.Itoa(i)
			h.state.Credentials = append(h.state.Credentials, Credential{ID: id, Kind: 4, OwnerID: in.TargetID, Expires: UTC{Seconds: 2001}})
			h.credentialSlots[id] = uint16(i)
		}
		if _, e := buildMutationPlan(h, "AssumeRole", in, UTC{Seconds: 2000}); e == nil {
			t.Fatal("1001st session")
		}
		h.state.Credentials[1].Expires = UTC{Seconds: 2000}
		p, e := buildMutationPlan(h, "AssumeRole", in, UTC{Seconds: 2000})
		if e != nil || p.slot != 1 || p.expired != 1 {
			t.Fatal("expired slot not reclaimed at original cutoff")
		}
	})
	t.Run("detachedMetadata", func(t *testing.T) {
		h := mutationFixture(t)
		h.state.Principals[1].Trust.Statements = []policy.TrustStatement{{Principals: []policy.TrustPrincipal{{UserID: h.state.Principals[0].ID}}, ExternalIDs: []string{"original"}}}
		d, _ := policy.Parse(mutationPolicy(), "123456789012")
		h.state.Principals[0].Policies = []InlinePolicy{{Name: "read", Document: d}}
		h.state.Credentials[0].Secret.Bytes = []byte{1}
		out := cloneRuntimeState(h.state)
		out.Principals[1].Trust.Statements[0].ExternalIDs[0] = "changed"
		out.Principals[0].Policies[0].Document.Statements[0].Actions[0] = "*"
		out.Credentials[0].Secret.Bytes[0] = 2
		if h.state.Principals[1].Trust.Statements[0].ExternalIDs[0] != "original" || h.state.Principals[0].Policies[0].Document.Statements[0].Actions[0] == "*" || h.state.Credentials[0].Secret.Bytes[0] != 1 {
			t.Fatal("detached reply rewrote retained authority")
		}
	})
}

func TestRuntimeIAMPureWorstCaseAuditCapacity(t *testing.T) {
	for _, need := range []uint64{1, 2} {
		s := durableaudit.Summary{Records: math.MaxUint64 - need, PendingRecords: 10000 - need, PendingBytes: 16777216 - 2048*need}
		if !runtimeAuditCapacity(s, need) {
			t.Fatal("exact capacity refused")
		}
		for _, mode := range []string{"sequence", "count", "bytes"} {
			bad := s
			switch mode {
			case "sequence":
				bad.Records++
			case "count":
				bad.PendingRecords++
			case "bytes":
				bad.PendingBytes++
			}
			if runtimeAuditCapacity(bad, need) {
				t.Fatal("worst-case capacity not reserved before private use")
			}
		}
	}
}
