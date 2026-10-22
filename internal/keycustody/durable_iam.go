// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/queryapi"
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type durableIAMExecutor struct{ owner *durableServiceOwner }

func (o *durableServiceOwner) iamHandler() (*queryapi.Handler, error) {
	if !databaseworker.DurableActivationAvailable() || o == nil || o.private == nil || o.ops == nil {
		return nil, errIdentityOwner
	}
	return queryapi.NewDurableIAM(&durableIAMExecutor{owner: o})
}
func (o *durableServiceOwner) runtimeIAMHost(ctx context.Context) (string, error) {
	original, ok := o.ops.durablePrivateOperations.(durableOriginalOperations)
	if !ok {
		return "", errIdentityOwner
	}
	h, creds, e := original.handler()
	if e != nil {
		return "", e
	}
	source, ok := h.(runtimePortsSource)
	if !ok {
		return "", errIdentityOwner
	}
	iam, _, e := source.privateRuntimePorts(ctx, creds)
	if e != nil || iam < 1024 {
		return "", errIdentityOwner
	}
	return "127.0.0.1:" + strconv.FormatUint(uint64(iam), 10), nil
}

func (r *durableIAMExecutor) ExecuteIAM(request *http.Request, id [16]byte) (action string, value identity.Result, public *sigv4.Error) {
	return r.execute(request, id, "iam")
}
func (r *durableSTSReader) AssumeRole(request *http.Request, id [16]byte) (*identity.SessionResult, *sigv4.Error) {
	if r == nil {
		return nil, runtimeIAMError("InternalFailure", 500)
	}
	_, value, public := (&durableIAMExecutor{owner: r.owner}).execute(request, id, "sts")
	return value.Session, public
}
func (r *durableIAMExecutor) execute(request *http.Request, id [16]byte, service string) (action string, value identity.Result, public *sigv4.Error) {
	var body []byte
	var p url.Values
	if service == "iam" {
		body, p, public = queryapi.ParseDurableIAM(request)
	} else {
		body, p, public = queryapi.ParseDurableSTS(request)
		if public == nil && p.Get("Action") != "AssumeRole" {
			public = runtimeIAMError("InvalidAction", 400)
		}
	}
	if public != nil {
		return "", value, public
	}
	action = p.Get("Action")
	if r == nil || r.owner == nil || id == ([16]byte{}) || !r.owner.operation.TryLock() {
		return action, value, runtimeIAMError("ServiceUnavailable", 503)
	}
	o := r.owner
	defer o.operation.Unlock()
	if o.private == nil || o.private.state == nil || o.ops == nil {
		return action, value, runtimeIAMError("InternalFailure", 500)
	}
	s := o.private.state
	db, ok := o.ops.database.(*databaseProcess)
	if !ok {
		return action, value, runtimeIAMError("InternalFailure", 500)
	}
	o.ops.request = request.Context()
	defer func() { o.ops.request = nil }()
	started := time.Now()
	err := s.run(true, func(work context.Context) error {
		held, committed := false, false
		defer func() {
			if held && !committed {
				_, _, _ = db.read(work, databaseworker.ReadRequest{Action: databaseworker.AbortRead, Binding: s.binding})
			}
		}()
		if !o.ops.requestLive() || !privateLive(work) || s.ops.guard() != nil {
			return errIdentityLifetimeShutdown
		}
		if _, _, e := db.read(work, databaseworker.ReadRequest{Action: databaseworker.BeginIAM, Binding: s.binding, IAMAction: action}); e != nil {
			return e
		}
		held = true
		at, e := s.confirmTime(work)
		if e != nil {
			return e
		}
		_, state, e := db.read(work, databaseworker.ReadRequest{Action: databaseworker.LoadIAM, Binding: s.binding, Time: at})
		if e != nil {
			return e
		}
		if state.Control.ActiveKey != s.loaded.Control.ActiveKey {
			return errIdentityLifetimeShutdown
		}
		material, e := s.ops.checkMaterial(work, state, at)
		if e != nil || material == nil {
			return errIdentityLifetimeShutdown
		}
		defer material.discard()
		if !o.ops.requestLive() || !privateLive(work) || s.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		var host string
		if service == "sts" {
			host, e = o.runtimeHost(work)
		} else {
			host, e = o.runtimeIAMHost(work)
		}
		if e != nil {
			return e
		}
		now := time.Unix(at.Seconds, int64(at.Nanoseconds)).UTC()
		verifier := sigv4.Verifier{Service: service, Region: "us-east-1", Host: host, Account: string(s.binding.Account[:]), Clock: func() time.Time { return now }, Lookup: func(ctx context.Context, key string) (sigv4.Credential, bool) {
			if ctx.Err() != nil || !privateLive(work) || !o.ops.requestLive() {
				return sigv4.Credential{}, false
			}
			return runtimeCredential(state, material, key, now)
		}}
		principal, auth := verifier.Verify(request, body)
		public = auth
		if public == nil {
			current, valid := runtimeCredential(state, material, principal.CredentialID, now)
			if !valid || current.Principal != principal {
				public = runtimeIAMError("UnrecognizedClientException", 403)
			}
		}
		resource := ""
		if public == nil && runtimeIAMReadAction(action) {
			var decision runtimeIAMReadResult
			decision, public, e = runtimeIAMReadPrivate(work, o, state, material, principal, action, p)
			if e != nil {
				return e
			}
			value, resource = decision.value, decision.resource
		} else if public == nil {
			var mutationCommitted bool
			value, resource, public, mutationCommitted, e = runtimeIAMMutation(work, o, db, state, principal, action, p, id, started)
			committed = mutationCommitted
			if e != nil {
				return e
			}
			if mutationCommitted {
				committed = true
				return nil
			}
		}
		at, e = s.confirmTime(work)
		if e != nil {
			return e
		}
		if auth == nil {
			if finalAuth := runtimeActorTime(state, principal, at); finalAuth != nil {
				public = finalAuth
				value = identity.Result{}
			}
		}
		if !o.ops.requestLive() || !privateLive(work) || s.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		record, e := runtimeIAMRecord(work, s.binding, id, at, action, principal, resource, public, "result", started)
		if e != nil {
			return e
		}
		if _, _, e = db.read(work, databaseworker.ReadRequest{Action: databaseworker.CompleteRead, Binding: s.binding, Record: &record}); e != nil {
			return e
		}
		committed = true
		if !o.ops.requestLive() || !privateLive(work) || s.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		return nil
	})
	if err != nil {
		return action, identity.Result{}, runtimeIAMError("InternalFailure", 500)
	}
	return action, value, public
}

func runtimeIAMReadPrivate(ctx context.Context, o *durableServiceOwner, state statecontrol.HydratedState, m *durablePrivateMaterial, principal sigv4.Principal, action string, p url.Values) (out runtimeIAMReadResult, public *sigv4.Error, result error) {
	target, e := runtimeIAMTarget(state, principal, action, p)
	if e != nil {
		return out, e, nil
	}
	targetID, prefix := "", p.Get("PathPrefix")
	if action == "ListUsers" || action == "ListRoles" {
		if prefix == "" {
			prefix = "/"
		}
	} else if target != nil {
		targetID = target.ID
	}
	binding := runtimeMarkerBinding(principal.Account, action, targetID, prefix)
	cursor := ""
	if p.Get("Marker") != "" {
		at, e := o.private.state.confirmTime(ctx)
		if e != nil {
			return out, nil, e
		}
		if public := runtimeActorTime(state, principal, at); public != nil {
			return out, public, nil
		}
		if !privateLive(ctx) || !o.ops.requestLive() || o.private.state.ops.guard() != nil || !privateLive(ctx) {
			return out, nil, errIdentityLifetimeShutdown
		}
		var valid bool
		cursor, valid = runtimeMarkerDecode(m.cursor, binding, p.Get("Marker"))
		if !privateLive(ctx) || !o.ops.requestLive() || o.private.state.ops.guard() != nil || !privateLive(ctx) {
			return out, nil, errIdentityLifetimeShutdown
		}
		if !valid {
			return out, runtimeIAMError("ValidationError", 400), nil
		}
	}
	out, public = runtimeIAMRead(state, principal, action, p, cursor)
	if public != nil {
		return out, public, nil
	}
	if len(out.documents) > 0 {
		queries := make([]statecontrol.DocumentQuery, len(out.documents))
		for i, d := range out.documents {
			queries[i] = statecontrol.DocumentQuery{Kind: d.kind, OwnerID: d.owner, PolicyName: d.name}
		}
		db, ok := o.ops.database.(*databaseProcess)
		if !ok {
			return runtimeIAMReadResult{}, nil, errIdentityLifetimeShutdown
		}
		documents, e := db.documents(ctx, queries)
		if e != nil || len(documents) != len(queries) {
			return runtimeIAMReadResult{}, nil, errIdentityLifetimeShutdown
		}
		pageBytes := 0
		for i, d := range documents {
			if d.Query != queries[i] || len(d.Raw) < 1 || len(d.Raw) > 262144 {
				return runtimeIAMReadResult{}, nil, errIdentityLifetimeShutdown
			}
			encoded := strings.ReplaceAll(url.QueryEscape(d.Raw), "+", "%20")
			if out.value.Role != nil {
				out.value.Role.AssumeRolePolicyDocument = encoded
			} else if len(out.value.Roles) > 0 {
				out.value.Roles[i].AssumeRolePolicyDocument = encoded
				size, encodeError := runtimeRolePageSize(out.value.Roles[i])
				if encodeError != nil {
					return runtimeIAMReadResult{}, nil, errIdentityOwner
				}
				if size > (1<<20)-4096-pageBytes {
					if i == 0 {
						return runtimeIAMReadResult{}, nil, errIdentityOwner
					}
					out.value.Roles = out.value.Roles[:i]
					out.truncated = true
					out.value.IsTruncated = true
					out.last = out.value.Roles[i-1].RoleName
					break
				}
				pageBytes += size
			} else {
				out.value.PolicyDocument = encoded
			}
		}
	}
	if out.truncated {
		at, e := o.private.state.confirmTime(ctx)
		if e != nil {
			return runtimeIAMReadResult{}, nil, e
		}
		if public := runtimeActorTime(state, principal, at); public != nil {
			return runtimeIAMReadResult{}, public, nil
		}
		if !privateLive(ctx) || !o.ops.requestLive() || o.private.state.ops.guard() != nil || !privateLive(ctx) {
			return runtimeIAMReadResult{}, nil, errIdentityLifetimeShutdown
		}
		out.value.Marker = runtimeMarkerEncode(m.cursor, binding, out.last)
		if !privateLive(ctx) || !o.ops.requestLive() || o.private.state.ops.guard() != nil || !privateLive(ctx) {
			return runtimeIAMReadResult{}, nil, errIdentityLifetimeShutdown
		}
	}
	return out, nil, nil
}

func runtimeIAMRecord(ctx context.Context, binding statecontrol.Binding, id [16]byte, at statecontrol.UTC, action string, principal sigv4.Principal, resource string, public *sigv4.Error, phase string, started time.Time) (durableaudit.Record, error) {
	if !privateLive(ctx) || id == ([16]byte{}) {
		return durableaudit.Record{}, errIdentityOwner
	}
	r := durableaudit.Record{Binding: durableaudit.Binding{Environment: binding.Environment, Account: string(binding.Account[:])}, RequestID: id, Time: durableaudit.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}, Service: "iam", Action: action, Result: "success", Phase: phase, ResourceID: resource, PrincipalID: principal.UserID}
	if action == "AssumeRole" {
		r.Service = "sts"
	}
	if principal.RoleID != "" {
		r.PrincipalID = principal.RoleID
	}
	if public != nil {
		r.Result = "error"
		r.Code = public.Code
		r.PrincipalID = ""
		r.ResourceID = ""
	} else if phase == "attempt" {
		r.Result = "attempt"
	}
	if _, e := rand.Read(r.EventID[:]); e != nil || !privateLive(ctx) {
		return durableaudit.Record{}, errIdentityLifetimeShutdown
	}
	us := time.Since(started).Microseconds()
	if us < 0 {
		return durableaudit.Record{}, errIdentityLifetimeShutdown
	}
	r.LatencyUS = uint64(us)
	return r, nil
}

// Only the already verified immutable actor from this SAME locked snapshot may
// survive a later confirmed time. This metadata check does not use a secret.
func runtimeActorTime(state statecontrol.HydratedState, principal sigv4.Principal, at statecontrol.UTC) *sigv4.Error {
	current, ok := runtimePrincipal(state, principal.CredentialID, time.Unix(at.Seconds, int64(at.Nanoseconds)).UTC())
	if !ok || current.Principal != principal {
		code := "UnrecognizedClientException"
		if principal.RoleID != "" {
			code = "ExpiredTokenException"
		}
		return runtimeIAMError(code, 403)
	}
	return nil
}
