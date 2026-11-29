// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/policy"
	"math"
	"reflect"
	"strings"
)

type plannedBinding struct {
	statement, principal, slot uint16
	arn, id                    string
	root                       bool
}
type mutationPlan struct {
	input        MutationInput
	kind, slot   uint16
	historySlot  uint32
	document     policy.Document
	trust        policy.TrustDocument
	bindings     []plannedBinding
	replacing    bool
	sweepAt      UTC
	expired      uint64
	roleSessions uint64
	oldBindings  uint64
}

func denied(code string) error { return &MutationError{Code: code} }
func (c *Control) mutationReady() bool {
	return c.resumeRead() && c.runtimeRead.loaded && c.runtimeRead.iam && c.runtimeRead.mutation && !c.runtimeRead.refused && c.runtimeRead.snapshot != nil
}
func mutationActor(h *hydration, in MutationInput, at UTC) error {
	pi, ok := h.principals[in.ActorID]
	ci, found := h.credentials[in.ActorCredentialID]
	if !ok || !found {
		return denied("UnrecognizedClientException")
	}
	p := h.state.Principals[pi]
	credential := h.state.Credentials[ci]
	if credential.OwnerID != p.ID || credential.Kind == 3 && (p.Kind != 1 || credential.Status != "Active") || credential.Kind == 4 && (p.Kind != 2 || credential.Status != "" || beforeOrEqual(credential.Expires, at)) {
		return denied("UnrecognizedClientException")
	}
	return nil
}
func (c *Control) PlanMutation(input MutationInput) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.mutationReady() || c.runtimeRead.plan != nil || !MutationShape(input) {
		return c.failRead()
	}
	h := c.runtimeRead.snapshot
	plan, e := buildMutationPlan(h, c.runtimeRead.action, input, c.runtimeRead.at)
	if e != nil {
		if _, ok := e.(*MutationError); ok {
			c.runtimeRead.refused = true
			if o, err := c.pauseRead(); err != nil {
				return o, err
			}
			return Outcome{}, e
		}
		return c.failRead()
	}
	if input.Description != nil {
		v := *input.Description
		plan.input.Description = &v
	}
	c.runtimeRead.plan = plan
	return c.pauseRead()
}
func buildMutationPlan(h *hydration, action string, in MutationInput, at UTC) (*mutationPlan, error) {
	if h == nil || mutationActor(h, in, at) != nil {
		return nil, denied("UnrecognizedClientException")
	}
	p := &mutationPlan{input: in, sweepAt: at}
	allowed := MutationInput{ActorID: in.ActorID, ActorCredentialID: in.ActorCredentialID}
	target, exists := h.principals[in.TargetID]
	var principal Principal
	if exists {
		principal = h.state.Principals[target]
	}
	switch action {
	case "CreateUser", "CreateRole":
		allowed.Name = in.Name
		allowed.Path = in.Path
		if !nameOK(in.Name, 1, 64) || !pathOK(in.Path) {
			return nil, denied("ValidationError")
		}
		p.kind = 1
		if action == "CreateRole" {
			p.kind = 2
			allowed.Description = in.Description
			allowed.MaxSessionSeconds = in.MaxSessionSeconds
			allowed.Document = in.Document
			if in.MaxSessionSeconds < 3600 || in.MaxSessionSeconds > 43200 || in.Description != nil && !descriptionOK(*in.Description) {
				return nil, denied("ValidationError")
			}
		}
		count := 0
		for _, v := range h.state.Principals {
			if v.Kind == p.kind {
				count++
				if strings.EqualFold(v.Name, in.Name) {
					return nil, denied("EntityAlreadyExists")
				}
			}
		}
		if count >= 100 {
			return nil, denied("LimitExceeded")
		}
		used := make([]bool, 101)
		for id, slot := range h.principalSlots {
			if h.state.Principals[h.principals[id]].Kind == p.kind {
				used[slot] = true
			}
		}
		for i := 1; i <= 100; i++ {
			if !used[i] {
				p.slot = uint16(i)
				break
			}
		}
	case "DeleteUser", "DeleteRole":
		allowed.TargetID = in.TargetID
		want := uint16(1)
		if action == "DeleteRole" {
			want = 2
		}
		if !exists || principal.Kind != want {
			return nil, denied("NoSuchEntity")
		}
		if len(principal.Policies) != 0 {
			return nil, denied("DeleteConflict")
		}
		for _, v := range h.state.Credentials {
			if v.OwnerID == in.TargetID {
				if want == 1 {
					return nil, denied("DeleteConflict")
				}
				p.roleSessions++
			}
		}
		p.kind = want
		for _, s := range principal.Trust.Statements {
			p.oldBindings += uint64(len(s.Principals))
		}
	case "PutUserPolicy", "PutRolePolicy", "DeleteUserPolicy", "DeleteRolePolicy":
		allowed.TargetID = in.TargetID
		allowed.PolicyName = in.PolicyName
		want := uint16(1)
		if action == "PutRolePolicy" || action == "DeleteRolePolicy" {
			want = 2
		}
		if !exists || principal.Kind != want {
			return nil, denied("NoSuchEntity")
		}
		if !nameOK(in.PolicyName, 1, 128) {
			return nil, denied("ValidationError")
		}
		p.kind = want
		for _, x := range principal.Policies {
			if x.Name == in.PolicyName {
				p.replacing = true
				p.slot = h.policySlots[in.TargetID+"\x00"+in.PolicyName]
			}
		}
		if strings.HasPrefix(action, "Put") {
			allowed.Document = in.Document
			d, e := policy.Parse(in.Document, string(h.c.binding.Account[:]))
			if e != nil {
				return nil, denied("MalformedPolicyDocument")
			}
			p.document = d
			size := d.Size
			for _, x := range principal.Policies {
				if x.Name != in.PolicyName {
					size += x.Document.Size
				}
			}
			limit := 2048
			if want == 2 {
				limit = 10240
			}
			if size > limit || !p.replacing && len(principal.Policies) >= 10 {
				return nil, denied("LimitExceeded")
			}
			if !p.replacing {
				used := [11]bool{}
				for _, x := range principal.Policies {
					used[h.policySlots[in.TargetID+"\x00"+x.Name]] = true
				}
				for i := 1; i <= 10; i++ {
					if !used[i] {
						p.slot = uint16(i)
						break
					}
				}
			}
		} else if !p.replacing {
			return nil, denied("NoSuchEntity")
		}
	case "UpdateAssumeRolePolicy":
		allowed.TargetID = in.TargetID
		allowed.Document = in.Document
		if !exists || principal.Kind != 2 {
			return nil, denied("NoSuchEntity")
		}
		p.kind = 2
		for _, s := range principal.Trust.Statements {
			p.oldBindings += uint64(len(s.Principals))
		}
	case "CreateAccessKey":
		allowed.TargetID = in.TargetID
		if !exists || principal.Kind != 1 {
			return nil, denied("NoSuchEntity")
		}
		p.kind = 3
		used := [3]bool{}
		count := 0
		for _, v := range h.state.Credentials {
			if v.Kind == 3 && v.OwnerID == in.TargetID {
				count++
				used[h.credentialSlots[v.ID]] = true
			}
		}
		if count >= 2 {
			return nil, denied("LimitExceeded")
		}
		for i := 1; i <= 2; i++ {
			if !used[i] {
				p.slot = uint16(i)
				break
			}
		}
	case "UpdateAccessKey", "DeleteAccessKey":
		allowed.TargetID = in.TargetID
		allowed.CredentialID = in.CredentialID
		if !exists || principal.Kind != 1 {
			return nil, denied("NoSuchEntity")
		}
		ci, ok := h.credentials[in.CredentialID]
		if !ok || h.state.Credentials[ci].OwnerID != in.TargetID || h.state.Credentials[ci].Kind != 3 {
			return nil, denied("NoSuchEntity")
		}
		p.kind = 3
		if action == "UpdateAccessKey" {
			allowed.Status = in.Status
			if in.Status != "Active" && in.Status != "Inactive" {
				return nil, denied("ValidationError")
			}
		}
	case "AssumeRole":
		allowed.TargetID = in.TargetID
		allowed.SessionName = in.SessionName
		allowed.DurationSeconds = in.DurationSeconds
		if !exists || principal.Kind != 2 {
			return nil, denied("NoSuchEntity")
		}
		actor := h.state.Principals[h.principals[in.ActorID]]
		if actor.Kind != 1 {
			return nil, denied("ValidationError")
		}
		if !nameOK(in.SessionName, 2, 64) || in.DurationSeconds < 900 || in.DurationSeconds > principal.MaxSessionSeconds || in.DurationSeconds > 43200 {
			return nil, denied("ValidationError")
		}
		p.kind = 4
		used := make([]bool, 1001)
		count := 0
		for _, v := range h.state.Credentials {
			if v.Kind == 4 {
				if beforeOrEqual(v.Expires, at) {
					p.expired++
				} else {
					count++
					used[h.credentialSlots[v.ID]] = true
				}
			}
		}
		if count >= 1000 {
			return nil, denied("LimitExceeded")
		}
		for i := 1; i <= 1000; i++ {
			if !used[i] {
				p.slot = uint16(i)
				break
			}
		}
	default:
		return nil, ErrRejected
	}
	if !reflect.DeepEqual(in, allowed) {
		return nil, denied("ValidationError")
	}
	if action == "CreateRole" || action == "UpdateAssumeRolePolicy" {
		var e error
		p.trust, p.bindings, e = newTrustBindings(h, in.Document)
		if e != nil {
			return nil, e
		}
	}
	if action == "CreateUser" || action == "CreateRole" || action == "CreateAccessKey" || action == "AssumeRole" {
		if len(h.objects) >= 65536 || h.state.Control.AllocationFloor == math.MaxUint64 || p.slot == 0 {
			return nil, denied("InternalFailure")
		}
		used := make([]bool, 65537)
		for _, v := range h.objects {
			if v.slot < 1 || v.slot > 65536 {
				return nil, ErrRejected
			}
			used[v.slot] = true
		}
		for i := 1; i <= 65536; i++ {
			if !used[i] {
				p.historySlot = uint32(i)
				break
			}
		}
		if p.historySlot == 0 {
			return nil, denied("InternalFailure")
		}
	}
	return p, nil
}
func newTrustBindings(h *hydration, raw string) (policy.TrustDocument, []plannedBinding, error) {
	d, e := policy.ParseTrust(raw, string(h.c.binding.Account[:]), func(arn string) (string, bool) {
		for _, p := range h.state.Principals {
			if p.Kind == 1 && p.ARN == arn {
				return p.ID, true
			}
		}
		return "", false
	})
	if e != nil {
		return d, nil, denied("MalformedPolicyDocument")
	}
	if d.Size > 2048 {
		return d, nil, denied("LimitExceeded")
	}
	var root struct{ Statement json.RawMessage }
	if json.Unmarshal([]byte(raw), &root) != nil {
		return d, nil, ErrRejected
	}
	var statements []json.RawMessage
	if len(root.Statement) > 0 && root.Statement[0] == '[' {
		if json.Unmarshal(root.Statement, &statements) != nil {
			return d, nil, ErrRejected
		}
	} else {
		statements = []json.RawMessage{root.Statement}
	}
	var out []plannedBinding
	for si, r := range statements {
		var s struct{ Principal struct{ AWS json.RawMessage } }
		if json.Unmarshal(r, &s) != nil {
			return d, nil, ErrRejected
		}
		var arns []string
		if len(s.Principal.AWS) > 0 && s.Principal.AWS[0] == '[' {
			if json.Unmarshal(s.Principal.AWS, &arns) != nil {
				return d, nil, ErrRejected
			}
		} else {
			var a string
			if json.Unmarshal(s.Principal.AWS, &a) != nil {
				return d, nil, ErrRejected
			}
			arns = []string{a}
		}
		for pi, arn := range arns {
			if si > 63 || pi > 2047 || len(out) >= 2048 {
				return d, nil, denied("LimitExceeded")
			}
			p := d.Statements[si].Principals[pi]
			slot := len(out) + 1
			if slot < 1 || slot > 2048 {
				return d, nil, ErrRejected
			}
			out = append(out, plannedBinding{statement: uint16(si), principal: uint16(pi), slot: uint16(slot), arn: arn, id: p.UserID, root: p.Root})
		}
	}
	if len(out) == 0 {
		return d, nil, ErrRejected
	}
	return d, out, nil
}
func (c *Control) ProposeMutation(proposal AllocationProposal) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.mutationReady() || c.runtimeRead.plan == nil || c.runtimeRead.proposal != nil || c.runtimeRead.plan.historySlot == 0 {
		return c.failRead()
	}
	h := c.runtimeRead.snapshot
	p := c.runtimeRead.plan
	reject := func() (Outcome, error) {
		c.runtimeRead.refused = true
		if o, e := c.pauseRead(); e != nil {
			return o, e
		}
		return Outcome{}, denied("InternalFailure")
	}
	if !publicID(proposal.PublicID, p.kind, proposal.Generation) || proposal.Generation <= h.state.Control.AllocationFloor {
		return reject()
	}
	if c.refreshIAMTime(proposal.Issued) != nil {
		return c.failRead()
	}
	if _, ok := h.objects[proposal.PublicID]; ok {
		return reject()
	}
	if p.kind <= 2 {
		if proposal.SecretRecordID != ([16]byte{}) || proposal.Expires != (UTC{}) || proposal.TokenHash != ([32]byte{}) {
			return reject()
		}
	} else {
		if proposal.SecretRecordID == ([16]byte{}) || h.secretIDs[proposal.SecretRecordID] {
			return reject()
		}
		if p.kind == 3 {
			if proposal.Expires != (UTC{}) || proposal.TokenHash != ([32]byte{}) {
				return reject()
			}
		} else {
			if !validUTC(proposal.Expires) || proposal.Expires.Nanoseconds != proposal.Issued.Nanoseconds || proposal.Expires.Seconds-proposal.Issued.Seconds != int64(p.input.DurationSeconds) {
				return reject()
			}
		}
	}
	copy := proposal
	c.runtimeRead.proposal = &copy
	return c.pauseRead()
}
func (c *Control) PrepareMutation(in MutationCompletion) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.mutationReady() || c.runtimeRead.plan == nil || c.runtimeRead.prepared != nil {
		return c.failRead()
	}
	r := c.runtimeRead
	h := r.snapshot
	p := r.plan
	if c.refreshIAMTime(in.Time) != nil || mutationActor(h, p.input, in.Time) != nil {
		return c.failRead()
	}
	if p.historySlot != 0 && r.proposal == nil || p.historySlot == 0 && r.proposal != nil {
		return c.failRead()
	}
	if p.historySlot != 0 && p.kind == 4 && beforeOrEqual(r.proposal.Expires, in.Time) {
		return c.failRead()
	}
	if p.historySlot != 0 && p.kind >= 3 {
		if !credentialEnvelope(in.Envelope, credentialPurpose(p.kind), h.state.Control.ActiveKey.ID) {
			return c.failRead()
		}
	} else if len(in.Envelope) != 0 {
		return c.failRead()
	}
	resource := p.input.TargetID
	if p.kind <= 2 && p.historySlot != 0 {
		resource = r.proposal.PublicID
	}
	for i, record := range in.Records {
		wantPhase, wantResult := "attempt", "attempt"
		if i == 1 {
			wantPhase, wantResult = "result", "success"
		}
		if record.Binding != (durableaudit.Binding{Environment: c.binding.Environment, Account: string(c.binding.Account[:])}) || record.Service != r.service || record.Action != r.action || record.Sequence != 0 || record.Time != (durableaudit.UTC{Seconds: in.Time.Seconds, Nanoseconds: in.Time.Nanoseconds}) || record.Phase != wantPhase || record.Result != wantResult || record.Code != "" || record.PrincipalID != p.input.ActorID || record.ResourceID != resource {
			return c.failRead()
		}
	}
	if in.Records[0].EventID == in.Records[1].EventID || in.Records[0].RequestID != in.Records[1].RequestID || in.Records[1].LatencyUS < in.Records[0].LatencyUS {
		return c.failRead()
	}
	for i, record := range in.Records {
		record.Sequence = uint64(i + 1)
		if _, e := durableaudit.Encode(record); e != nil {
			return c.failRead()
		}
	}
	if c.applyMutation(p, r.proposal, in.Envelope) != nil {
		return c.failRead()
	}
	// Full reread rejects fixed DML binding/completeness drift before its audit and
	// COMMIT. It does not deliver newly sealed secrets or become parent authority.
	after, e := c.hydrateHeld(c.ctx)
	if e != nil || after.state.Control.Binding != c.binding || after.state.Control.Watermark != in.Time {
		return c.failRead()
	}
	if p.historySlot != 0 && after.state.Control.AllocationFloor != r.proposal.Generation {
		return c.failRead()
	}
	if p.kind <= 2 && p.historySlot != 0 {
		r.ids[r.proposal.PublicID] = true
	}
	copy := in.Records
	r.prepared = &copy
	return c.pauseRead()
}

// CommitMutation requires independently reconfirmed durable time after the full
// prepared DML readback. The original outer transaction and attempt are unchanged.
// Prepared success metadata may only advance its UTC and latency; a late actor or
// session expires by aborting the original transaction, never by committing DML
// with an error record.
func (c *Control) CommitMutation(in MutationCompletion) (Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	if !c.mutationReady() || c.runtimeRead.plan == nil || c.runtimeRead.prepared == nil || len(in.Envelope) != 0 {
		return c.failRead()
	}
	r := c.runtimeRead
	if c.refreshIAMTime(in.Time) != nil || mutationActor(r.snapshot, r.plan.input, in.Time) != nil {
		return c.failRead()
	}
	if r.plan.kind == 4 && r.proposal != nil && beforeOrEqual(r.proposal.Expires, in.Time) {
		return c.failRead()
	}
	for i, record := range in.Records {
		old := (*r.prepared)[i]
		if record.Time != (durableaudit.UTC{Seconds: in.Time.Seconds, Nanoseconds: in.Time.Nanoseconds}) || record.LatencyUS < old.LatencyUS {
			return c.failRead()
		}
		record.Time = old.Time
		record.LatencyUS = old.LatencyUS
		if record != old {
			return c.failRead()
		}
	}
	if c.appendRuntimeAudit(in.Records[:]) != nil {
		return c.failRead()
	}
	return c.commitRead()
}

func credentialPurpose(kind uint16) byte {
	if kind == 3 {
		return 1
	}
	if kind == 4 {
		return 2
	}
	return 0
}
