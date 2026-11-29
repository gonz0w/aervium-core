// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"github.com/gonz0w/aervium-core/internal/policy"
	"reflect"
)

func (c *Control) BeginIAM(action string) (Outcome, error) {
	_, ok := IAMOperation(action)
	if !ok {
		return Outcome{}, ErrRejected
	}
	service := "iam"
	if action == "AssumeRole" {
		service = "sts"
	}
	return c.beginRead(false, service, action)
}
func (c *Control) LoadIAM(at UTC) (HydratedState, Outcome, error) { return c.loadRead(at, false, true) }
func (c *Control) refreshIAMTime(at UTC) error {
	if !validUTC(at) || !beforeOrEqual(c.runtimeRead.at, at) {
		return ErrRejected
	}
	rows, e := c.read(c.ctx, qWatermark, 'T')
	if e != nil || len(rows) != 1 || !c.bound(rows[0]) {
		return ErrRejected
	}
	actual, e := utcAt(rows[0], 2)
	if e != nil || actual != at {
		return ErrRejected
	}
	c.runtimeRead.at = at
	return nil
}

// Make detached return values independent of private locked metadata. Raw policy
// bytes are never retained; only their already bounded parsed semantic form.
func cloneRuntimeState(s HydratedState) HydratedState {
	out := s
	out.Principals = append([]Principal(nil), s.Principals...)
	for i, p := range s.Principals {
		q := &out.Principals[i]
		if p.Description != nil {
			v := *p.Description
			q.Description = &v
		}
		q.Trust.Statements = append([]policy.TrustStatement(nil), p.Trust.Statements...)
		for j, t := range p.Trust.Statements {
			q.Trust.Statements[j].Principals = append([]policy.TrustPrincipal(nil), t.Principals...)
			q.Trust.Statements[j].ExternalIDs = append([]string(nil), t.ExternalIDs...)
		}
		q.Policies = append([]InlinePolicy(nil), p.Policies...)
		for j, x := range p.Policies {
			q.Policies[j].Document.Statements = append([]policy.Statement(nil), x.Document.Statements...)
			for k, v := range x.Document.Statements {
				q.Policies[j].Document.Statements[k].Actions = append([]string(nil), v.Actions...)
				q.Policies[j].Document.Statements[k].Resources = append([]string(nil), v.Resources...)
			}
		}
	}
	out.Credentials = append([]Credential(nil), s.Credentials...)
	for i, c := range s.Credentials {
		out.Credentials[i].Secret.Bytes = bytes.Clone(c.Secret.Bytes)
	}
	out.Endpoint.CA = bytes.Clone(s.Endpoint.CA)
	out.Endpoint.Leaf = bytes.Clone(s.Endpoint.Leaf)
	for i, r := range s.Endpoint.Secrets {
		out.Endpoint.Secrets[i].Envelope = bytes.Clone(r.Envelope)
	}
	return out
}

var qRoleDocument = querySpec{`SELECT environment_id,account_id,trust_document,trust_size,policy_contract::pg_catalog.int4 AS policy_contract,binding_contract::pg_catalog.int4 AS binding_contract FROM aervium_identity.live_principal WHERE ` + contextPredicate + ` AND public_id=$3 AND kind=2 LIMIT 2`, columns(column{"trust_document", 17, 524290}, column{"trust_size", 23, 11}, column{"policy_contract", 23, 11}, column{"binding_contract", 23, 11}), 2}
var qPolicyDocument = querySpec{`SELECT environment_id,account_id,document,semantic_size,policy_contract::pg_catalog.int4 AS policy_contract FROM aervium_identity.inline_policy WHERE ` + contextPredicate + ` AND owner_id=$3 AND owner_kind=$4 AND policy_name=$5 LIMIT 2`, columns(column{"document", 17, 524290}, column{"semantic_size", 23, 11}, column{"policy_contract", 23, 11}), 2}

func runtimeIAMProjection(sql string) (Projection, bool) {
	for _, q := range []querySpec{qRoleDocument, qPolicyDocument} {
		if q.sql == sql {
			p := Projection{ID: "runtime-public-document", MaxRows: q.max, CommandTag: "SELECT", TxStatuses: "T"}
			for _, c := range q.columns {
				p.Columns = append(p.Columns, ProjectionColumn{Name: c.name, OID: c.oid, MaxBytes: c.width})
			}
			return p, true
		}
	}
	return mutationProjection(sql)
}
func (c *Control) ReadDocuments(queries []DocumentQuery) ([]PublicDocument, Outcome, error) {
	if c == nil || c.controlState == nil || !c.operation.TryLock() {
		return nil, Outcome{}, ErrRejected
	}
	defer c.operation.Unlock()
	bad := func() ([]PublicDocument, Outcome, error) { o, e := c.failRead(); return nil, o, e }
	if !c.resumeRead() || !c.runtimeRead.loaded || !c.runtimeRead.iam || c.runtimeRead.mutation || c.runtimeRead.documentsRead || !ValidDocumentQueries(queries) || c.runtimeRead.snapshot == nil {
		return bad()
	}
	c.runtimeRead.documentsRead = true
	h := c.runtimeRead.snapshot
	out := make([]PublicDocument, 0, len(queries))
	total := 0
	for _, query := range queries {
		if !c.readLive() {
			return bad()
		}
		pi, ok := h.principals[query.OwnerID]
		if !ok {
			return bad()
		}
		p := h.state.Principals[pi]
		var raw []byte
		var e error
		switch query.Kind {
		case RoleTrustDocument:
			if p.Kind != 2 || (c.runtimeRead.action != "GetRole" && c.runtimeRead.action != "ListRoles") || c.runtimeRead.action == "GetRole" && len(queries) != 1 {
				return bad()
			}
			rows, err := c.read(c.ctx, qRoleDocument, 'T', h.args(query.OwnerID)...)
			if err != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][4]) != "1" || string(rows[0][5]) != "1" {
				return bad()
			}
			var ok bool
			raw, ok = boundedBytes(rows[0][2], MaxPublicDocumentBytes)
			size, valid := decimal(rows[0][3], 2048)
			if !ok || !valid || size > 2048 {
				return bad()
			}
			copy := *h
			copy.bindings = 0
			doc, err := copy.trust(c.ctx, query.OwnerID, raw)
			if err != nil || doc.Size != int(size) || !reflect.DeepEqual(doc, p.Trust) {
				return bad()
			}
		case UserPolicyDocument, RolePolicyDocument:
			kind := uint16(1)
			action := "GetUserPolicy"
			if query.Kind == RolePolicyDocument {
				kind = 2
				action = "GetRolePolicy"
			}
			if len(queries) != 1 || p.Kind != kind || c.runtimeRead.action != action {
				return bad()
			}
			rows, err := c.read(c.ctx, qPolicyDocument, 'T', h.args(query.OwnerID, int32(kind), query.PolicyName)...)
			if err != nil || len(rows) != 1 || !c.bound(rows[0]) || string(rows[0][4]) != "1" {
				return bad()
			}
			var ok bool
			raw, ok = boundedBytes(rows[0][2], MaxPublicDocumentBytes)
			size, valid := decimal(rows[0][3], 10240)
			if !ok || !valid || size > 10240 {
				return bad()
			}
			doc, err := policy.Parse(string(raw), string(c.binding.Account[:]))
			found := false
			for _, v := range p.Policies {
				if v.Name == query.PolicyName && reflect.DeepEqual(v.Document, doc) {
					found = true
				}
			}
			if err != nil || doc.Size != int(size) || !found {
				return bad()
			}
		default:
			return bad()
		}
		if e != nil || len(raw) > MaxPublicDocumentsBytes-total {
			return bad()
		}
		total += len(raw)
		out = append(out, PublicDocument{Query: query, Raw: string(raw)})
	}
	o, e := c.pauseRead()
	if e != nil {
		return nil, o, e
	}
	return out, o, nil
}
