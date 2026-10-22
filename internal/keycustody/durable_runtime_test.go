// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"net/http"
	"testing"
	"time"
)

// Public registry metadata only: no secret, signing, HMAC, parse/open or native IO.
func TestDurableRuntimePureCurrentMetadata(t *testing.T) {
	var b statecontrol.Binding
	copy(b.Account[:], "123456789012")
	s := statecontrol.HydratedState{Control: statecontrol.RestartControl{Binding: b}, Principals: []statecontrol.Principal{{ID: "public-user", Kind: 1, ARN: "arn:aws:iam::123456789012:user/public"}}, Credentials: []statecontrol.Credential{{ID: "public-key-id", OwnerID: "public-user", Kind: 3, Generation: 7, Status: "Active"}}}
	now := time.Unix(2000, 0)
	v, ok := runtimePrincipal(s, "public-key-id", now)
	if !ok || v.Secret != "" || v.Principal.CredentialGeneration != 7 || v.Principal.UserID != "public-user" {
		t.Fatal("currentregistry")
	}
	s.Credentials[0].Status = "Inactive"
	if _, ok = runtimePrincipal(s, "public-key-id", now); ok {
		t.Fatal("inactivereused")
	}
	s.Credentials[0].Status = "Active"
	s.Principals[0].ID = "other"
	if _, ok = runtimePrincipal(s, "public-key-id", now); ok {
		t.Fatal("orphanowner")
	}
	s.Principals[0] = statecontrol.Principal{ID: "public-user", Kind: 2, Name: "reader", ARN: "role"}
	s.Credentials[0].Kind = 4
	s.Credentials[0].Status = ""
	s.Credentials[0].SessionName = "session"
	s.Credentials[0].Expires = statecontrol.UTC{Seconds: 2001}
	v, ok = runtimePrincipal(s, "public-key-id", now)
	if !ok || !v.Temporary || v.Principal.RoleID != "public-user" || v.Principal.ARN != "arn:aws:sts::123456789012:assumed-role/reader/session" {
		t.Fatal("sessionregistry")
	}
	if _, ok = runtimePrincipal(s, "public-key-id", time.Unix(2001, 0)); ok {
		t.Fatal("expiredsession")
	}
	s.Credentials[0].Status = "Active"
	if _, ok = runtimePrincipal(s, "public-key-id", now); ok {
		t.Fatal("sessionacceptedIAMstatus")
	}
}
func TestDurableRuntimePureFixedGateAndRefusal(t *testing.T) {
	o := &durableServiceOwner{}
	if h, e := o.stsReadHandler(); e == nil || h != nil || o.private != nil {
		t.Fatal("activationgate")
	}
	r := &durableSTSReader{owner: o}
	q, _ := http.NewRequest("GET", "https://127.0.0.1/?Action=GetCallerIdentity&Version=2011-06-15", nil)
	p, e := r.GetCallerIdentity(q, [16]byte{1})
	if e == nil || p != (sigv4.Principal{}) || o.private != nil {
		t.Fatal("missingowneracquired")
	}
	p, e = r.GetCallerIdentity(nil, [16]byte{1})
	if e == nil || p != (sigv4.Principal{}) {
		t.Fatal("nilrequest")
	}
	var db *databaseProcess
	if _, _, e := db.read(context.Background(), databaseworker.ReadRequest{}); e == nil {
		t.Fatal("nildatabase")
	}
}
