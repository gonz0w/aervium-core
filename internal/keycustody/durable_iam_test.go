// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"math"
	"net/url"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/policy"
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"time"
)

// Literal public metadata only. No credential/profile parser, randomness, private
// material, HMAC/Seal, native collector, SQL, listener or child is executed.
func iamMetadata() (statecontrol.HydratedState, sigv4.Principal) {
	var binding statecontrol.Binding
	copy(binding.Account[:], "123456789012")
	document := policy.Document{Statements: []policy.Statement{{Actions: []string{"iam:*"}, Resources: []string{"*"}}}}
	state := statecontrol.HydratedState{Control: statecontrol.RestartControl{Binding: binding}, Principals: []statecontrol.Principal{
		{ID: "actor", Kind: 1, Name: "admin", ARN: "arn:aws:iam::123456789012:user/admin", Path: "/", Policies: []statecontrol.InlinePolicy{{Name: "allowed", Document: document}}},
		{ID: "reader", Kind: 2, Name: "Reader", Path: "/team/", ARN: "arn:aws:iam::123456789012:role/team/Reader", MaxSessionSeconds: 3600},
		{ID: "zed", Kind: 1, Name: "Zed", Path: "/team/", ARN: "arn:aws:iam::123456789012:user/team/Zed"},
	}}
	return state, sigv4.Principal{Account: "123456789012", UserID: "actor", ARN: state.Principals[0].ARN, CredentialID: "metadata-key"}
}
func TestDurableIAMPureCurrentAuthorizationAndProjection(t *testing.T) {
	s, p := iamMetadata()
	r, e := runtimeIAMRead(s, p, "GetRole", url.Values{"RoleName": {"reader"}}, "")
	if e != nil || r.value.Role == nil || r.value.Role.RoleID != "reader" || r.value.Role.AssumeRolePolicyDocument != "" || len(r.documents) != 1 || r.documents[0] != (runtimeIAMDocument{1, "reader", ""}) {
		t.Fatal("role source selection")
	}
	s.Principals[0].Policies[0].Document.Statements[0].Deny = true
	if _, e = runtimeIAMRead(s, p, "GetRole", url.Values{"RoleName": {"Reader"}}, ""); e == nil || e.Code != "AccessDenied" {
		t.Fatal("old policy authorized")
	}
	if _, e = runtimeIAMRead(s, p, "GetUser", url.Values{"UserName": {"absent"}}, ""); e == nil || e.Code != "AccessDenied" {
		t.Fatal("existence leaked before policy")
	}
}
func TestDurableIAMPureListsAndImmutableTarget(t *testing.T) {
	s, p := iamMetadata()
	r, e := runtimeIAMRead(s, p, "ListUsers", url.Values{"MaxItems": {"1"}}, "")
	if e != nil || len(r.value.Users) != 1 || r.value.Users[0].UserName != "Zed" || !r.truncated || r.last != "Zed" {
		t.Fatal("case sensitive stable order")
	}
	r, e = runtimeIAMRead(s, p, "ListUsers", url.Values{"MaxItems": {"1"}}, "Zed")
	if e != nil || len(r.value.Users) != 1 || r.value.Users[0].UserName != "admin" || r.truncated {
		t.Fatal("continuation metadata")
	}
	r, e = runtimeIAMRead(s, p, "ListUsers", url.Values{"PathPrefix": {"/team/"}}, "")
	if e != nil || len(r.value.Users) != 1 || r.value.Users[0].UserID != "zed" {
		t.Fatal("filter")
	}
	if runtimeMarkerBinding(p.Account, "ListUserPolicies", "old-id", "") == runtimeMarkerBinding(p.Account, "ListUserPolicies", "new-id", "") {
		t.Fatal("name reuse binding")
	}
}
func TestDurableIAMPureSessionUsesCurrentRolePolicy(t *testing.T) {
	s, p := iamMetadata()
	s.Principals[1].Policies = s.Principals[0].Policies
	p.RoleID = "reader"
	p.UserID = "reader:session"
	p.ARN = "arn:aws:sts::123456789012:assumed-role/Reader/session"
	if _, e := runtimeIAMRead(s, p, "ListUsers", url.Values{}, ""); e != nil {
		t.Fatal("current role policy")
	}
	s.Principals[1].ID = "recreated-reader"
	if _, e := runtimeIAMRead(s, p, "ListUsers", url.Values{}, ""); e == nil || e.Code != "UnrecognizedClientException" {
		t.Fatal("recreated role revived actor")
	}
}
func TestDurableIAMPureGenerationAndNullPrivateEntry(t *testing.T) {
	s := &durablePrivateState{}
	if g, e := runtimeGeneration(s, 7); e != nil || g != 8 {
		t.Fatal("initial floor")
	}
	if g, e := runtimeGeneration(s, 7); e != nil || g != 9 {
		t.Fatal("failed private gap reused")
	}
	if g, e := runtimeGeneration(s, 100); e != nil || g != 101 {
		t.Fatal("durable floor ignored")
	}
	if _, e := runtimeGeneration(s, math.MaxUint64); e == nil {
		t.Fatal("generation overflow")
	}
	if _, e := runtimeAllocate(context.Background(), nil, statecontrol.HydratedState{}, "CreateAccessKey"); e == nil {
		t.Fatal("private entry admitted")
	}
	o := &durableServiceOwner{}
	if h, e := o.iamHandler(); e == nil || h != nil {
		t.Fatal("activation gate")
	}
}
func TestDurableIAMPureMutationInputsAndValidation(t *testing.T) {
	_, p := iamMetadata()
	in := runtimeMutationInput(p, nil, "CreateRole", url.Values{"RoleName": {"Reader"}, "AssumeRolePolicyDocument": {"public text"}, "Description": {""}})
	if in.Path != "/" || in.MaxSessionSeconds != 3600 || in.ActorID != p.UserID || in.ActorCredentialID != p.CredentialID || in.Description == nil || *in.Description != "" || in.PolicyName != "" || in.CredentialID != "" {
		t.Fatal("fixed input")
	}
	if e := identity.ValidateRequest("GetUser", url.Values{"RoleName": {"Reader"}}); e == nil {
		t.Fatal("cross action input")
	}
}

func TestDurableIAMPureRolePageResponseAndSessionExpiry(t *testing.T) {
	role := identity.Role{RoleName: "Reader", AssumeRolePolicyDocument: strings.Repeat("%20", 200000)}
	n, e := runtimeRolePageSize(role)
	if e != nil || n > (1<<20)-4096 || n*2 <= (1<<20)-4096 {
		t.Fatal("large role page must truncate before second member")
	}
	at := statecontrol.UTC{Seconds: 2000, Nanoseconds: 99}
	expires, e := runtimeSessionExpiry(at, 900)
	if e != nil || expires.Seconds != 2900 || expires.Nanoseconds != 99 {
		t.Fatal("session boundary")
	}
	if _, e = runtimeSessionExpiry(statecontrol.UTC{Seconds: 253402300000}, 900); e == nil {
		t.Fatal("expiry overflow")
	}
}
func TestDurableIAMPureAssumeRoleImmutableTrust(t *testing.T) {
	s, p := iamMetadata()
	s.Principals[0].Policies = nil
	s.Principals[1].Trust = policy.TrustDocument{Statements: []policy.TrustStatement{{Principals: []policy.TrustPrincipal{{UserID: p.UserID}}}}}
	params := url.Values{"RoleArn": {s.Principals[1].ARN}, "RoleSessionName": {"browser"}}
	if _, e := runtimeAssumeTarget(s, p, params); e != nil {
		t.Fatal("direct immutable trust")
	}
	s.Principals[0].ID = "new-user"
	p.UserID = "new-user"
	if _, e := runtimeAssumeTarget(s, p, params); e == nil || e.Code != "AccessDenied" {
		t.Fatal("same name inherited old direct trust")
	}
}

type iamSealMetadataOps struct {
	durablePrivateOperations // Unused methods are deliberately unavailable.
	seals                    int
}

func (*iamSealMetadataOps) guard() error   { return nil }
func (*iamSealMetadataOps) now() time.Time { return time.Unix(2000, 0) }
func (*iamSealMetadataOps) transaction(_ context.Context, q databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	r := databaseworker.TransactionResult{Action: q.Action, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}
	if q.Action == databaseworker.ReserveAttempt {
		r.Ordinal = 1
	} else {
		r.Time = q.Time
	}
	return r, statecontrol.HydratedState{}, nil
}
func (f *iamSealMetadataOps) seal(context.Context, *durableSealTicket, []byte) ([]byte, error) {
	f.seals++
	return nil, errIdentityOwner
}
func TestDurableIAMPurePreSealExpiredActorBurnsReservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state, _ := iamMetadata()
	state.Control.ActiveKey = statecontrol.KeyLifetime{ID: [16]byte{1}}
	state.Credentials = []statecontrol.Credential{{ID: "public-session", OwnerID: "reader", Kind: 4, Generation: 7, SessionName: "browser", Expires: statecontrol.UTC{Seconds: 1500}}}
	actor, ok := runtimePrincipal(state, "public-session", time.Unix(1000, 0))
	if !ok {
		t.Fatal("initial metadata")
	}
	ops := &iamSealMetadataOps{}
	s := &durablePrivateState{ops: ops, loaded: state, binding: state.Control.Binding}
	if s.clock.initialize(statecontrol.UTC{Seconds: 1000}) != nil {
		t.Fatal("clock")
	}
	if _, e := runtimeSealSigning(ctx, s, state, actor.Principal, [16]byte{2}, 1, statecontrol.UTC{}, []byte("opaque-before-seal")); e == nil {
		t.Fatal("expired actor reached Seal")
	}
	if ops.seals != 0 || s.lastOrdinal != 1 || s.clock.committed.Seconds != 2000 {
		t.Fatal("reservation refunded or private use performed")
	}
}

func TestDurableIAMPurePreSealExpiredProposalBurnsReservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state, _ := iamMetadata()
	state.Control.ActiveKey = statecontrol.KeyLifetime{ID: [16]byte{1}}
	state.Credentials = []statecontrol.Credential{{ID: "public-key", OwnerID: "actor", Kind: 3, Generation: 7, Status: "Active"}}
	actor, ok := runtimePrincipal(state, "public-key", time.Unix(1000, 0))
	if !ok {
		t.Fatal("initial metadata")
	}
	ops := &iamSealMetadataOps{}
	s := &durablePrivateState{ops: ops, loaded: state, binding: state.Control.Binding}
	if s.clock.initialize(statecontrol.UTC{Seconds: 1000}) != nil {
		t.Fatal("clock")
	}
	if _, e := runtimeSealSigning(ctx, s, state, actor.Principal, [16]byte{2}, 2, statecontrol.UTC{Seconds: 1500}, []byte("opaque-before-seal")); e == nil {
		t.Fatal("expired proposal reached Seal")
	}
	if ops.seals != 0 || s.lastOrdinal != 1 {
		t.Fatal("private use or reservation refund")
	}
}
