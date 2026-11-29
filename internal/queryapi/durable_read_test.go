// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type durableReadFake struct {
	calls   int
	failure bool
}

func (f *durableReadFake) GetCallerIdentity(r *http.Request, id [16]byte) (sigv4.Principal, *sigv4.Error) {
	f.calls++
	if id == ([16]byte{}) || f.failure {
		return sigv4.Principal{}, apiError("InternalFailure", "Commit unconfirmed.", 500)
	}
	return sigv4.Principal{Account: "123456789012", UserID: "public-user", ARN: "arn:aws:iam::123456789012:user/public"}, nil
}
func TestDurableQueryPureFixedParser(t *testing.T) {
	for _, path := range []string{"?Action=GetCallerIdentity&Version=2011-06-15", "?Action=GetCallerIdentity&Version=2011-06-15&UserName=x", "?Action=AssumeRole&Version=2011-06-15", "?Action=GetCallerIdentity&Version=x"} {
		q, _ := http.NewRequest("GET", "https://127.0.0.1/"+path, nil)
		_, e := ParseCallerIdentity(q)
		if (e == nil) != (path == "?Action=GetCallerIdentity&Version=2011-06-15") {
			t.Fatal("fixedsyntax")
		}
	}
	q, _ := http.NewRequest("POST", "https://127.0.0.1/", strings.NewReader(strings.Repeat("x", MaxBodyBytes+1)))
	q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, e := ParseCallerIdentity(q); e == nil {
		t.Fatal("bodycap")
	}
}
func TestDurableQueryPureCommittedFakeBoundary(t *testing.T) {
	for _, failure := range []bool{false, true} {
		f := &durableReadFake{failure: failure}
		h, e := NewDurableSTSRead(f)
		if e != nil {
			t.Fatal(e)
		}
		w := httptest.NewRecorder()
		q, _ := http.NewRequest("GET", "https://127.0.0.1/?Action=GetCallerIdentity&Version=2011-06-15", nil)
		h.serveDurableIdentity(w, q, "public-request-id", [16]byte{1})
		if f.calls != 1 {
			t.Fatal("calls")
		}
		if failure {
			if w.Code != 500 || strings.Contains(w.Body.String(), "GetCallerIdentityResult") {
				t.Fatal("unconfirmedresponse")
			}
		} else if w.Code != 200 || !strings.Contains(w.Body.String(), "<UserId>public-user</UserId>") {
			t.Fatal("publicserialization")
		}
	}
}
