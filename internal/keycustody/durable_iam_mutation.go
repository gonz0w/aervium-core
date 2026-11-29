// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/policy"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func runtimeMutationInput(principal sigv4.Principal, target *statecontrol.Principal, action string, p url.Values) statecontrol.MutationInput {
	actor := principal.UserID
	if principal.RoleID != "" {
		actor = principal.RoleID
	}
	in := statecontrol.MutationInput{ActorID: actor, ActorCredentialID: principal.CredentialID}
	if target != nil {
		in.TargetID = target.ID
	}
	switch action {
	case "CreateUser", "CreateRole":
		in.Name = p.Get("UserName")
		if action == "CreateRole" {
			in.Name = p.Get("RoleName")
			in.Document = p.Get("AssumeRolePolicyDocument")
			in.MaxSessionSeconds = 3600
			if p.Get("MaxSessionDuration") != "" {
				n, _ := strconv.ParseUint(p.Get("MaxSessionDuration"), 10, 32)
				in.MaxSessionSeconds = uint32(n)
			}
			if d, ok := p["Description"]; ok {
				value := d[0]
				in.Description = &value
			}
		}
		in.Path = p.Get("Path")
		if in.Path == "" {
			in.Path = "/"
		}
	case "UpdateAccessKey", "DeleteAccessKey":
		in.CredentialID = p.Get("AccessKeyId")
		in.Status = p.Get("Status")
	case "PutUserPolicy", "PutRolePolicy", "DeleteUserPolicy", "DeleteRolePolicy":
		in.PolicyName = p.Get("PolicyName")
		in.Document = p.Get("PolicyDocument")
	case "UpdateAssumeRolePolicy":
		in.Document = p.Get("PolicyDocument")
	case "AssumeRole":
		in.SessionName = p.Get("RoleSessionName")
		in.DurationSeconds = 3600
		if p.Get("DurationSeconds") != "" {
			n, _ := strconv.ParseUint(p.Get("DurationSeconds"), 10, 32)
			in.DurationSeconds = uint32(n)
		}
	}
	return in
}
func runtimeGeneration(s *durablePrivateState, floor uint64) (uint64, error) {
	if s == nil {
		return 0, errIdentityOwner
	}
	g := floor
	if s.attemptedGeneration > g {
		g = s.attemptedGeneration
	}
	if g == math.MaxUint64 {
		return 0, errIdentityOwner
	}
	g++
	s.attemptedGeneration = g // Failed private allocations leave process-local gaps.
	return g, nil
}

type runtimeAllocation struct {
	proposal statecontrol.AllocationProposal
	raw      [30]byte
	secret   string
	token    string
	tokenRaw [32]byte
}

func (a *runtimeAllocation) discard() {
	clear(a.raw[:])
	clear(a.tokenRaw[:])
	a.secret = ""
	a.token = ""
}

func runtimeAllocate(ctx context.Context, s *durablePrivateState, state statecontrol.HydratedState, action string) (out runtimeAllocation, result error) {
	// Null native admission precedes ALL entropy/credential generation. Pure
	// tests exercise this refusal and generation arithmetic separately only.
	if !databaseworker.DurableActivationAvailable() || !privateLive(ctx) || s == nil || s.ops == nil || s.ops.guard() != nil || !privateLive(ctx) {
		return out, errIdentityOwner
	}
	g, e := runtimeGeneration(s, state.Control.AllocationFloor)
	if e != nil {
		return out, e
	}
	out.proposal.Generation = g
	out.proposal.Issued = s.clock.committed
	var randomID [11]byte
	if _, e = rand.Read(randomID[:]); e != nil || !privateLive(ctx) {
		return out, errIdentityLifetimeShutdown
	}
	if action == "CreateUser" || action == "CreateRole" {
		binary.BigEndian.PutUint64(randomID[:8], g)
		prefix := "AIDA"
		if action == "CreateRole" {
			prefix = "AROA"
		}
		out.proposal.PublicID = prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(randomID[:])[:17]
		return out, nil
	}
	if action != "CreateAccessKey" && action != "AssumeRole" {
		return out, errIdentityOwner
	}
	prefix := "AKIA"
	if action == "AssumeRole" {
		prefix = "ASIA"
	}
	out.proposal.PublicID = prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(randomID[:10])
	if !privateLive(ctx) || s.ops.guard() != nil || !privateLive(ctx) {
		return out, errIdentityLifetimeShutdown
	}
	if _, e = rand.Read(out.proposal.SecretRecordID[:]); e != nil || !privateLive(ctx) {
		return out, errIdentityLifetimeShutdown
	}
	return out, nil
}
func runtimeIAMDenied(r databaseworker.ReadResult) *sigv4.Error {
	if r.Code != databaseworker.ReadDenied {
		return nil
	}
	status := 400
	switch r.ErrorCode {
	case "AccessDenied", "UnrecognizedClientException", "ExpiredTokenException":
		status = 403
	case "NoSuchEntity":
		status = 404
	case "EntityAlreadyExists", "DeleteConflict", "LimitExceeded":
		status = 409
	case "InternalFailure":
		status = 500
	}
	return runtimeIAMError(r.ErrorCode, status)
}

func runtimeIAMMutation(ctx context.Context, o *durableServiceOwner, db *databaseProcess, state statecontrol.HydratedState, principal sigv4.Principal, action string, p url.Values, id [16]byte, started time.Time) (value identity.Result, resource string, public *sigv4.Error, committed bool, result error) {
	s := o.private.state
	var target *statecontrol.Principal
	if action == "AssumeRole" {
		target, public = runtimeAssumeTarget(state, principal, p)
	} else {
		target, public = runtimeIAMTarget(state, principal, action, p)
	}
	if public != nil {
		return value, "", public, false, nil
	}
	if target != nil {
		resource = target.ID
	}
	in := runtimeMutationInput(principal, target, action, p)
	response, _, e := db.read(ctx, databaseworker.ReadRequest{Action: databaseworker.PlanMutation, Binding: s.binding, Mutation: &in})
	if e != nil {
		return value, resource, nil, false, e
	}
	if public = runtimeIAMDenied(response); public != nil {
		return value, resource, public, false, nil
	}
	allocation := action == "CreateUser" || action == "CreateRole" || action == "CreateAccessKey" || action == "AssumeRole"
	var a runtimeAllocation
	defer a.discard()
	var envelope []byte
	if allocation {
		a, e = runtimeAllocate(ctx, s, state, action)
		if e != nil {
			return value, resource, nil, false, e
		}
		if action == "AssumeRole" {
			expires, e := runtimeSessionExpiry(a.proposal.Issued, in.DurationSeconds)
			if e != nil {
				return value, resource, nil, false, e
			}
			a.proposal.Expires = expires
			if !privateLive(ctx) || s.ops.guard() != nil || !privateLive(ctx) {
				return value, resource, nil, false, errIdentityLifetimeShutdown
			}
			if _, e = rand.Read(a.tokenRaw[:]); e != nil || !privateLive(ctx) {
				return value, resource, nil, false, errIdentityLifetimeShutdown
			}
			a.token = base64.RawURLEncoding.EncodeToString(a.tokenRaw[:])
			a.proposal.TokenHash = sha256.Sum256([]byte(a.token))
		}
		response, _, e = db.read(ctx, databaseworker.ReadRequest{Action: databaseworker.ProposeMutation, Binding: s.binding, Proposal: &a.proposal})
		if e != nil {
			return value, resource, nil, false, e
		}
		if public = runtimeIAMDenied(response); public != nil {
			return value, resource, public, false, nil
		}
		if action == "CreateAccessKey" || action == "AssumeRole" {
			if !privateLive(ctx) || !o.ops.requestLive() || s.ops.guard() != nil || !privateLive(ctx) {
				return value, resource, nil, false, errIdentityLifetimeShutdown
			}
			if _, e = rand.Read(a.raw[:]); e != nil || !privateLive(ctx) {
				return value, resource, nil, false, errIdentityLifetimeShutdown
			}
			a.secret = base64.StdEncoding.EncodeToString(a.raw[:])
			purpose := secretformat.IAMSigning
			if action == "AssumeRole" {
				purpose = secretformat.STSSigning
			}
			plain, e := secretformat.EncodeSigning(purpose, a.secret)
			if e != nil {
				return value, resource, nil, false, e
			}
			defer clear(plain)
			envelope, e = runtimeSealSigning(ctx, s, state, principal, a.proposal.SecretRecordID, purpose, a.proposal.Expires, plain)
			if e != nil {
				if denied, ok := e.(*sigv4.Error); ok {
					return identity.Result{}, resource, denied, false, nil
				}
				return value, resource, nil, false, e
			}
		}
	}
	at, e := s.confirmTime(ctx)
	if e != nil {
		return value, resource, nil, false, e
	}
	if action == "CreateUser" {
		u := identity.User{Path: in.Path, UserName: in.Name, UserID: a.proposal.PublicID, ARN: "arn:aws:iam::" + principal.Account + ":user" + in.Path + in.Name, CreateDate: time.Unix(a.proposal.Issued.Seconds, int64(a.proposal.Issued.Nanoseconds)).UTC()}
		value.User = &u
		resource = u.UserID
	}
	if action == "CreateRole" {
		r := identity.Role{Path: in.Path, RoleName: in.Name, RoleID: a.proposal.PublicID, ARN: "arn:aws:iam::" + principal.Account + ":role" + in.Path + in.Name, CreateDate: time.Unix(a.proposal.Issued.Seconds, int64(a.proposal.Issued.Nanoseconds)).UTC(), AssumeRolePolicyDocument: strings.ReplaceAll(url.QueryEscape(in.Document), "+", "%20"), MaxSessionDuration: int(in.MaxSessionSeconds), Description: in.Description}
		value.Role = &r
		resource = r.RoleID
	}
	if action == "CreateAccessKey" {
		value.Key = &identity.AccessKey{KeyMetadata: identity.KeyMetadata{UserName: target.Name, AccessKeyID: a.proposal.PublicID, Status: "Active", CreateDate: time.Unix(a.proposal.Issued.Seconds, int64(a.proposal.Issued.Nanoseconds)).UTC()}, Secret: a.secret}
	}
	if action == "AssumeRole" {
		value.Session = &identity.SessionResult{Credentials: identity.SessionCredentials{AccessKeyID: a.proposal.PublicID, Secret: a.secret, Token: a.token, Expiration: time.Unix(a.proposal.Expires.Seconds, int64(a.proposal.Expires.Nanoseconds)).UTC()}, User: identity.AssumedRoleUser{ARN: "arn:aws:sts::" + principal.Account + ":assumed-role/" + target.Name + "/" + in.SessionName, ID: target.ID + ":" + in.SessionName}}
	}
	pair, e := runtimeIAMPair(ctx, s.binding, id, at, action, principal, resource, started)
	if e != nil {
		return identity.Result{}, resource, nil, false, e
	}
	completion := statecontrol.MutationCompletion{Time: at, Envelope: envelope, Records: pair}
	response, _, e = db.read(ctx, databaseworker.ReadRequest{Action: databaseworker.PrepareMutation, Binding: s.binding, Completion: &completion})
	if e != nil {
		return identity.Result{}, resource, nil, false, e
	}
	if public = runtimeIAMDenied(response); public != nil {
		return identity.Result{}, resource, public, false, nil
	}
	// DML/full readback are positively staged, never committed. The final
	// independent clock confirmation cannot renew this original operation.
	at, e = s.confirmTime(ctx)
	if e != nil {
		return identity.Result{}, resource, nil, false, e
	}
	latency := time.Since(started).Microseconds()
	if latency < 0 {
		return identity.Result{}, resource, nil, false, errIdentityLifetimeShutdown
	}
	for i := range pair {
		pair[i].Time = durableaudit.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}
		pair[i].LatencyUS = uint64(latency)
	}
	final := statecontrol.MutationCompletion{Time: at, Records: pair}
	if _, _, e = db.read(ctx, databaseworker.ReadRequest{Action: databaseworker.CommitMutation, Binding: s.binding, Completion: &final}); e != nil {
		return identity.Result{}, resource, nil, false, e
	}
	committed = true
	if !privateLive(ctx) || !o.ops.requestLive() || s.ops.guard() != nil || !privateLive(ctx) {
		return identity.Result{}, resource, nil, true, errIdentityLifetimeShutdown
	}
	return value, resource, nil, true, nil
}
func runtimeIAMPair(ctx context.Context, binding statecontrol.Binding, id [16]byte, at statecontrol.UTC, action string, principal sigv4.Principal, resource string, started time.Time) (pair [2]durableaudit.Record, result error) {
	for i, phase := range []string{"attempt", "result"} {
		r, e := runtimeIAMRecord(ctx, binding, id, at, action, principal, resource, nil, phase, started)
		if e != nil {
			return pair, e
		}
		pair[i] = r
	}
	return pair, nil
}
func runtimeSealSigning(ctx context.Context, s *durablePrivateState, state statecontrol.HydratedState, principal sigv4.Principal, record [16]byte, purpose secretformat.Purpose, expires statecontrol.UTC, plain []byte) (sealed []byte, result error) {
	if !privateLive(ctx) || s == nil || state.Control.ActiveKey != s.loaded.Control.ActiveKey || record == ([16]byte{}) {
		return nil, errIdentityOwner
	}
	r, _, e := s.ops.transaction(ctx, databaseworker.TransactionRequest{Action: databaseworker.ReserveAttempt, Binding: s.binding, Key: statecontrol.KeyLifetime{ID: state.Control.ActiveKey.ID}})
	if e != nil || !durableConfirmed(r, databaseworker.ReserveAttempt) || s.lastOrdinal >= 16777216 || r.Ordinal != s.lastOrdinal+1 {
		return nil, errIdentityLifetimeShutdown
	}
	s.lastOrdinal = r.Ordinal
	at, e := s.confirmTime(ctx)
	if e != nil {
		return nil, e
	}
	if denied := runtimeActorTime(state, principal, at); denied != nil {
		return nil, denied
	}
	if purpose == secretformat.STSSigning && (!privateUTC(expires) || !privateBefore(at, expires)) {
		return nil, errIdentityOwner
	}
	if purpose == secretformat.IAMSigning && expires != (statecontrol.UTC{}) {
		return nil, errIdentityOwner
	}

	expected := secretformat.Context{Environment: secretformat.ID(s.binding.Environment), Account: string(s.binding.Account[:]), Record: secretformat.ID(record), WrappingKey: secretformat.ID(state.Control.ActiveKey.ID), Purpose: purpose}
	ticket := &durableSealTicket{state: &durableSealState{owner: s, ctx: ctx, expected: expected, ordinal: r.Ordinal}}
	defer ticket.burn()
	if !privateLive(ctx) || s.ops.guard() != nil || !privateLive(ctx) {
		return nil, errIdentityLifetimeShutdown
	}
	sealed, e = s.ops.seal(ctx, ticket, plain)
	if e != nil || !ticket.spent() || len(sealed) != len(plain)+60 || !privateLive(ctx) || s.ops.guard() != nil || !privateLive(ctx) {
		clear(sealed)
		return nil, errIdentityLifetimeShutdown
	}
	return sealed, nil
}

func runtimeSessionExpiry(at statecontrol.UTC, duration uint32) (statecontrol.UTC, error) {
	if !privateUTC(at) || duration < 900 || duration > 43200 || at.Seconds > 253402300799-int64(duration) {
		return statecontrol.UTC{}, errIdentityOwner
	}
	return statecontrol.UTC{Seconds: at.Seconds + int64(duration), Nanoseconds: at.Nanoseconds}, nil
}
func runtimeAssumeTarget(state statecontrol.HydratedState, principal sigv4.Principal, p url.Values) (*statecontrol.Principal, *sigv4.Error) {
	if e := identity.ValidateRequest("AssumeRole", p); e != nil {
		return nil, e
	}
	actor := runtimeIAMActor(state, principal)
	if actor == nil {
		return nil, runtimeIAMError("UnrecognizedClientException", 403)
	}
	if principal.RoleID != "" {
		return nil, runtimeIAMError("AccessDenied", 403)
	}
	arn := p.Get("RoleArn")
	if len(arn) < 20 || len(arn) > 2048 || !policy.ResourceARN(arn, principal.Account) || !strings.HasPrefix(arn, "arn:aws:iam::"+principal.Account+":role/") {
		return nil, runtimeIAMError("ValidationError", 400)
	}
	var target *statecontrol.Principal
	for i := range state.Principals {
		if state.Principals[i].Kind == 2 && state.Principals[i].ARN == arn {
			target = &state.Principals[i]
			break
		}
	}
	if target == nil {
		return nil, runtimeIAMError("NoSuchEntity", 404)
	}
	documents := make([]policy.Document, 0, len(actor.Policies))
	for _, p := range actor.Policies {
		documents = append(documents, p.Document)
	}
	allowed, denied := policy.Evaluate(documents, "sts:AssumeRole", target.ARN)
	direct, root, trustDenied := policy.TrustDecision(target.Trust, actor.ID, p.Get("ExternalId"))
	if denied || trustDenied || !(direct || root && allowed) {
		return nil, runtimeIAMError("AccessDenied", 403)
	}
	duration := 3600
	if p.Get("DurationSeconds") != "" {
		duration, _ = strconv.Atoi(p.Get("DurationSeconds"))
	}
	if duration > int(target.MaxSessionSeconds) {
		return nil, runtimeIAMError("ValidationError", 400)
	}
	return target, nil
}
