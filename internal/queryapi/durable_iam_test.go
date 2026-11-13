// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/sigv4"
)

type iamExecutorFake struct {
	failed bool
	calls  int
}

func (f *iamExecutorFake) ExecuteIAM(r *http.Request, id [16]byte) (string, identity.Result, *sigv4.Error) {
	f.calls++
	_, p, e := ParseDurableIAM(r)
	if e != nil {
		return "", identity.Result{}, e
	}
	if f.failed || id == ([16]byte{}) {
		return p.Get("Action"), identity.Result{}, apiError("InternalFailure", "Commit unconfirmed.", 500)
	}
	return p.Get("Action"), identity.Result{User: &identity.User{UserID: "public-id", UserName: "Reader", Path: "/", ARN: "arn:aws:iam::123456789012:user/Reader"}}, nil
}
func TestDurableIAMQueryPurePostRoutingAndCommitGate(t *testing.T) {
	for _, failed := range []bool{false, true} {
		f := &iamExecutorFake{failed: failed}
		h, e := NewDurableIAM(f)
		if e != nil {
			t.Fatal(e)
		}
		q, _ := http.NewRequest("POST", "https://127.0.0.1/", strings.NewReader("Action=GetUser&UserName=Reader&Version=2010-05-08"))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.serveDurableIAM(w, q, "public-request-id", [16]byte{1})
		if f.calls != 1 {
			t.Fatal("executor calls")
		}
		if failed {
			if w.Code != 500 || strings.Contains(w.Body.String(), "GetUserResult") {
				t.Fatal("unconfirmed response")
			}
		} else if w.Code != 200 || !strings.Contains(w.Body.String(), "<UserId>public-id</UserId>") || !strings.Contains(w.Body.String(), "GetUserResponse") {
			t.Fatal("post action lost after exact body read")
		}
	}
}
func TestDurableIAMQueryPurePublicBounds(t *testing.T) {
	for _, query := range []string{"Action=AssumeRole&Version=2010-05-08", "Action=GetRole&RoleName=x&Version=wrong", "Action=GetUser&UserName=x&RoleName=y&Version=2010-05-08", "Action=ListUsers&MaxItems=0&Version=2010-05-08"} {
		q, _ := http.NewRequest("GET", "https://127.0.0.1/?"+query, nil)
		if _, _, e := ParseDurableIAM(q); e == nil {
			t.Fatal("invalid public request")
		}
	}
	q, _ := http.NewRequest("POST", "https://127.0.0.1/", strings.NewReader(strings.Repeat("x", MaxBodyBytes+1)))
	q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, _, e := ParseDurableIAM(q); e == nil {
		t.Fatal("body cap")
	}
}

type stsIssuerFake struct{ identityCalls, sessionCalls int }

func (f *stsIssuerFake) GetCallerIdentity(r *http.Request, _ [16]byte) (sigv4.Principal, *sigv4.Error) {
	f.identityCalls++
	if _, e := ParseCallerIdentity(r); e != nil {
		return sigv4.Principal{}, e
	}
	return sigv4.Principal{Account: "123456789012", UserID: "public-id", ARN: "arn:aws:iam::123456789012:user/public"}, nil
}
func (f *stsIssuerFake) AssumeRole(r *http.Request, _ [16]byte) (*identity.SessionResult, *sigv4.Error) {
	f.sessionCalls++
	if _, _, e := ParseDurableSTS(r); e != nil {
		return nil, e
	}
	return nil, apiError("InternalFailure", "Unconfirmed session commit.", 500)
}
func TestDurableIAMQueryPureSTSDispatchPreservesPostBody(t *testing.T) {
	for _, action := range []string{"GetCallerIdentity", "AssumeRole"} {
		f := &stsIssuerFake{}
		h, e := NewDurableSTSRead(f)
		if e != nil {
			t.Fatal(e)
		}
		body := "Action=" + action + "&Version=2011-06-15"
		if action == "AssumeRole" {
			body += "&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2FReader&RoleSessionName=browser"
		}
		q, _ := http.NewRequest("POST", "https://127.0.0.1/", strings.NewReader(body))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.serveDurableIdentity(w, q, "public-request-id", [16]byte{1})
		if action == "GetCallerIdentity" {
			if f.identityCalls != 1 || f.sessionCalls != 0 || w.Code != 200 {
				t.Fatal("identity post body lost")
			}
		} else if f.sessionCalls != 1 || f.identityCalls != 0 || w.Code != 500 || strings.Contains(w.Body.String(), "AssumeRoleResult") {
			t.Fatal("unconfirmed session delivered")
		}
	}
}
