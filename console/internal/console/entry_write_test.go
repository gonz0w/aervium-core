// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Capture the newly allocated record at the response write, while the handler
// still holds its admission lock. A failed writer can have delivered headers,
// so retained-cookie replay must also fail after cleanup.
type entryWriter struct {
	*httptest.ResponseRecorder
	server *Server
	auth   bool
	mode   string
	record *record
	cookie *http.Cookie
	csrf   string
}

func (w *entryWriter) Write(body []byte) (int, error) {
	name := preauthCookie
	if w.auth {
		name = sessionCookie
	}
	for _, c := range (&http.Response{Header: w.Header()}).Cookies() {
		if c.Name == name && c.Value != "" {
			w.cookie = c
			w.record = w.server.lookup(browser("GET", "/", "", c), w.auth)
			if w.record != nil {
				w.csrf = w.record.csrf
			}
		}
	}
	switch w.mode {
	case "error":
		return 0, io.ErrClosedPipe
	case "short":
		return len(body) - 1, nil
	default:
		return w.ResponseRecorder.Write(body)
	}
}

func TestC0UndeliveredEntryRecordsAreRevoked(t *testing.T) {
	for _, auth := range []bool{false, true} {
		for _, mode := range []string{"error", "short", "delivered"} {
			stage := "entry"
			if auth {
				stage = "signin"
			}
			t.Run(stage+"/"+mode, func(t *testing.T) {
				f := newFixture(t, nil)
				r := browser("GET", "/signin", "")
				if auth {
					c, token := entry(t, f)
					body := url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode()
					r = browser("POST", "/signin", body, c)
				}
				w := &entryWriter{ResponseRecorder: httptest.NewRecorder(), server: f.s, auth: auth, mode: mode}
				f.s.ServeHTTP(w, r)
				if w.Code != 200 || w.record == nil || w.cookie == nil || len(w.csrf) != 43 {
					t.Fatal("response never reached newly allocated record admission")
				}
				expectedCalls := int32(0)
				if auth {
					expectedCalls = 1
				}
				if f.calls.Load() != expectedCalls || len(f.s.handlers) != 0 || len(f.s.outbound) != 0 || f.s.pending != 0 {
					t.Fatal("unexpected API calls, retry or retained admission slot")
				}
				for _, secret := range []string{synthetic.AccessKey, synthetic.Secret, synthetic.Token} {
					if strings.Contains(w.Body.String(), secret) || strings.Contains(w.Header().Get("Set-Cookie"), secret) {
						t.Fatal("credential appeared in response")
					}
				}
				if mode == "delivered" {
					if w.record.revoked || w.record.ctx.Err() != nil || f.s.lookup(browser("GET", "/", "", w.cookie), auth) != w.record {
						t.Fatal("successfully delivered record was invalidated")
					}
					if auth {
						if w.record.credentials != synthetic || !w.record.authenticated || len(f.s.sessions) != 1 || len(f.s.preauth) != 0 {
							t.Fatal("successful sign-in state changed")
						}
						if next := serve(f.s, browser("GET", "/", "", w.cookie)); next.Code != 200 || f.calls.Load() != 2 {
							t.Fatal("delivered session could not perform its next fresh read")
						}
					} else if w.record.authenticated || len(f.s.preauth) != 1 || len(f.s.sessions) != 0 || csrf(t, w.ResponseRecorder) != w.csrf {
						t.Fatal("successful pre-auth form changed")
					}
					return
				}
				if len(f.s.sessions) != 0 || len(f.s.preauth) != 0 || !w.record.revoked || w.record.ctx.Err() == nil ||
					w.record.credentials != (Credentials{}) || w.record.identity != (Identity{}) || w.record.csrf != "" || w.record.generation != 2 {
					t.Fatal("undelivered response retained record, credentials or live context")
				}
				if f.s.lookup(browser("GET", "/", "", w.cookie), auth) != nil {
					t.Fatal("failed response cookie still selects a live record")
				}
				if auth {
					if next := serve(f.s, browser("GET", "/", "", w.cookie)); next.Code != 303 {
						t.Fatal("failed sign-in cookie admitted a fresh identity read")
					}
				} else {
					body := url.Values{"csrf": {w.csrf}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode()
					if replay := serve(f.s, browser("POST", "/signin", body, w.cookie)); replay.Code != 403 {
						t.Fatal("undelivered pre-auth form was reusable")
					}
				}
				if f.calls.Load() != expectedCalls || len(f.s.sessions) != 0 || len(f.s.preauth) != 0 {
					t.Fatal("failed-response replay dispatched API work or retained state")
				}
			})
		}
	}
}
