// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/rand"
	"net/http"
	"strconv"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/queryapi"
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// The fixed source adapter is created only from the original service owner; it
// accepts neither a snapshot, signing key, verifier, clock nor SQL callback.
type durableSTSReader struct {
	owner *durableServiceOwner
}

func (o *durableServiceOwner) stsReadHandler() (*queryapi.Handler, error) {
	if !databaseworker.DurableActivationAvailable() || o == nil || o.private == nil || o.ops == nil {
		return nil, errIdentityOwner
	}
	return queryapi.NewDurableSTSRead(&durableSTSReader{owner: o})
}
func runtimeError(code string, status int) *sigv4.Error {
	return &sigv4.Error{Code: code, Message: "Durable identity handling is unavailable.", Status: status}
}
func (r *durableSTSReader) GetCallerIdentity(request *http.Request, id [16]byte) (principal sigv4.Principal, public *sigv4.Error) {
	body, parseError := queryapi.ParseCallerIdentity(request)
	if parseError != nil {
		return principal, parseError
	}
	if r == nil || r.owner == nil || id == ([16]byte{}) || !r.owner.operation.TryLock() {
		return principal, runtimeError("ServiceUnavailable", 503)
	}
	o := r.owner
	defer o.operation.Unlock()
	if o.private == nil || o.private.state == nil || o.ops == nil {
		return principal, runtimeError("InternalFailure", 500)
	}
	s := o.private.state
	db, ok := o.ops.database.(*databaseProcess)
	if !ok {
		return principal, runtimeError("InternalFailure", 500)
	}
	o.ops.request = request.Context()
	defer func() { o.ops.request = nil }()
	started := time.Now()
	err := s.run(true, func(work context.Context) error {
		held := false
		committed := false
		defer func() {
			if held && !committed {
				_, _, _ = db.read(work, databaseworker.ReadRequest{Action: databaseworker.AbortRead, Binding: s.binding})
			}
		}()
		if !o.ops.requestLive() || s.ops.guard() != nil {
			return errIdentityLifetimeShutdown
		}
		if _, _, e := db.read(work, databaseworker.ReadRequest{Action: databaseworker.BeginRead, Binding: s.binding}); e != nil {
			return e
		}
		held = true
		at, e := s.confirmTime(work)
		if e != nil {
			return e
		}
		_, state, e := db.read(work, databaseworker.ReadRequest{Action: databaseworker.LoadRead, Binding: s.binding, Time: at})
		if e != nil {
			return e
		}
		// Open only the CURRENT locked SQL snapshot using original held keys/time.
		// The detached startup cache is never request authority.
		material, e := s.ops.checkMaterial(work, state, at)
		if e != nil || material == nil {
			return errIdentityLifetimeShutdown
		}
		defer material.discard()
		if s.ops.guard() != nil || !o.ops.requestLive() {
			return errIdentityLifetimeShutdown
		}
		host, e := o.runtimeHost(work)
		if e != nil {
			return e
		}
		now := time.Unix(at.Seconds, int64(at.Nanoseconds)).UTC()
		verifier := sigv4.Verifier{Service: "sts", Region: "us-east-1", Host: host, Account: string(s.binding.Account[:]), Clock: func() time.Time { return now }, Lookup: func(ctx context.Context, key string) (sigv4.Credential, bool) {
			if ctx.Err() != nil || !privateLive(work) || !o.ops.requestLive() {
				return sigv4.Credential{}, false
			}
			return runtimeCredential(state, material, key, now)
		}}
		principal, public = verifier.Verify(request, body)
		// Reconfirm after authentication/private work, before the terminal audit.
		at, e = s.confirmTime(work)
		if e != nil {
			return e
		}
		now = time.Unix(at.Seconds, int64(at.Nanoseconds)).UTC()
		if public == nil {
			public = runtimeActorTime(state, principal, at)
		}
		record := durableaudit.Record{Binding: durableaudit.Binding{Environment: s.binding.Environment, Account: string(s.binding.Account[:])}, RequestID: id, Time: durableaudit.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}, Service: "sts", Action: "GetCallerIdentity", Result: "success", Phase: "result"}
		if public == nil {
			// Re-resolve the verified generation, status, owner and immutable ARN from
			// this SAME held state. GetCallerIdentity deliberately bypasses policy deny.
			current, valid := runtimeCredential(state, material, principal.CredentialID, now)
			if !valid || current.Principal != principal {
				public = runtimeError("UnrecognizedClientException", 403)
			}
		}
		if public != nil {
			record.Result = "error"
			record.Code = public.Code
			principal = sigv4.Principal{}
		} else {
			record.PrincipalID = principal.UserID
			if principal.RoleID != "" {
				record.PrincipalID = principal.RoleID
			}
			record.ResourceID = record.PrincipalID
		}
		if !o.ops.requestLive() || s.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		// Source-only entropy path: no test invokes this operation with real keys.
		if _, e = rand.Read(record.EventID[:]); e != nil {
			return errIdentityLifetimeShutdown
		}
		us := time.Since(started).Microseconds()
		if us < 0 {
			return errIdentityLifetimeShutdown
		}
		record.LatencyUS = uint64(us)
		if !o.ops.requestLive() || s.ops.guard() != nil {
			return errIdentityLifetimeShutdown
		}
		_, _, e = db.read(work, databaseworker.ReadRequest{Action: databaseworker.CompleteRead, Binding: s.binding, Record: &record})
		if e != nil {
			return e
		}
		committed = true
		if !o.ops.requestLive() || s.ops.guard() != nil || !privateLive(work) {
			return errIdentityLifetimeShutdown
		}
		return nil
	})
	if err != nil {
		return sigv4.Principal{}, runtimeError("InternalFailure", 500)
	}
	return principal, public
}
func runtimeCredential(state statecontrol.HydratedState, material *durablePrivateMaterial, key string, now time.Time) (sigv4.Credential, bool) {
	if material == nil {
		return sigv4.Credential{}, false
	}
	secret, ok := material.signing[key]
	if !ok || secret == "" {
		return sigv4.Credential{}, false
	}
	value, ok := runtimePrincipal(state, key, now)
	if !ok {
		return sigv4.Credential{}, false
	}
	value.Secret = secret
	return value, true
}

// Current public registry metadata only; no key, HMAC or plaintext operation.
func runtimePrincipal(state statecontrol.HydratedState, key string, now time.Time) (sigv4.Credential, bool) {
	for _, c := range state.Credentials {
		if c.ID != key || c.Kind == 3 && c.Status != "Active" || c.Kind == 4 && c.Status != "" {
			continue
		}
		for _, p := range state.Principals {
			if p.ID != c.OwnerID {
				continue
			}
			v := sigv4.Credential{Active: true, Principal: sigv4.Principal{Account: string(state.Control.Binding.Account[:]), CredentialID: c.ID, CredentialGeneration: c.Generation, UserID: p.ID, ARN: p.ARN}}
			if c.Kind == 3 && p.Kind == 1 {
				return v, true
			}
			if c.Kind == 4 && p.Kind == 2 && now.Before(time.Unix(c.Expires.Seconds, int64(c.Expires.Nanoseconds))) {
				v.Temporary = true
				v.TokenHash = c.TokenHash
				v.Expires = time.Unix(c.Expires.Seconds, int64(c.Expires.Nanoseconds)).UTC()
				v.Principal.RoleID = p.ID
				v.Principal.UserID = p.ID + ":" + c.SessionName
				v.Principal.ARN = "arn:aws:sts::" + string(state.Control.Binding.Account[:]) + ":assumed-role/" + p.Name + "/" + c.SessionName
				return v, true
			}
		}
	}
	return sigv4.Credential{}, false
}

// Read fixed listener metadata only from the original held configuration under
// the same live lower custody guard; no detached runtime port is accepted.
type runtimePortSource interface {
	privateSTSPort(context.Context, localidentity.Credentials) (uint16, error)
}

func (o *durableServiceOwner) runtimeHost(ctx context.Context) (string, error) {
	original, ok := o.ops.durablePrivateOperations.(durableOriginalOperations)
	if !ok {
		return "", errIdentityOwner
	}
	h, creds, e := original.handler()
	if e != nil {
		return "", e
	}
	source, ok := h.(runtimePortSource)
	if !ok {
		return "", errIdentityOwner
	}
	port, e := source.privateSTSPort(ctx, creds)
	if e != nil || port < 1024 {
		return "", errIdentityOwner
	}
	return "127.0.0.1:" + strconv.FormatUint(uint64(port), 10), nil
}
