// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

type observedFormBody struct {
	io.Reader
	reads int
}

func (b *observedFormBody) Read(p []byte) (int, error) {
	b.reads++
	return b.Reader.Read(p)
}
func (b *observedFormBody) Close() error { return nil }

func TestC0ProtectedFormsRejectRepeatedContentEncodingBeforeBody(t *testing.T) {
	for _, route := range []string{"/signin", "/logout", "/iam/user", "/iam/role", "/iam/users", "/iam/roles", "/iam/users/next", "/iam/roles/next"} {
		for _, tc := range []struct {
			name   string
			values []string
			valid  bool
		}{
			{"absent", nil, true},
			{"single-empty", []string{""}, true},
			{"empty-then-encoded", []string{"", "gzip"}, false},
			{"encoded-then-empty", []string{"gzip", ""}, false},
			{"two-empty", []string{"", ""}, false},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					switch r.Form.Get("Action") {
					case "GetUser":
						return userReply(200, goodUserXML), nil
					case "GetRole":
						return userReply(200, goodRoleXML), nil
					case "ListUsers", "ListRoles":
						role := r.Form.Get("Action") == "ListRoles"
						if r.Form.Get("Marker") != "" {
							return userReply(200, listEnvelope(role, "", `<IsTruncated>false</IsTruncated>`)), nil
						}
						row := listUserZed
						if role {
							row = listRoleZed
						}
						return userReply(200, listEnvelope(role, row, `<IsTruncated>true</IsTruncated><Marker>form-cursor-private</Marker>`)), nil
					default:
						t.Fatal("unexpected operation")
						return nil, errIAMUnavailable
					}
				})
				var c *http.Cookie
				var token, body string
				var original *record
				var saved map[string]listCursor
				if route == "/signin" {
					c, token = entry(t, f)
					original = f.s.lookup(browser("POST", route, "", c), false)
					body = url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode()
				} else {
					c, token = signIn(t, f)
					listRoute := "/iam/users"
					if strings.Contains(route, "role") {
						listRoute = "/iam/roles"
					}
					w := serve(f.s, browser("POST", listRoute, listStart(token, "/team/"), c))
					handle := pageHandle(t, w)
					original = f.s.lookup(browser("POST", route, "", c), true)
					saved = make(map[string]listCursor)
					for key, cursor := range original.cursors {
						saved[key] = cursor
					}
					switch route {
					case "/logout":
						body = url.Values{"csrf": {token}}.Encode()
					case "/iam/user":
						body = lookupBody(token, "Reader")
					case "/iam/role":
						body = roleLookupBody(token, "Reader")
					case "/iam/users", "/iam/roles":
						body = listStart(token, "/team/")
					default:
						body = listNext(token, handle)
					}
				}
				identity, credentials := original.identity, original.credentials
				generation, last := original.generation, original.last
				beforeSTS, beforeIAM := f.calls.Load(), calls.Load()
				r := browser("POST", route, body, c)
				observed := &observedFormBody{Reader: strings.NewReader(body)}
				r.Body = observed
				for _, value := range tc.values {
					r.Header.Add("Content-Encoding", value)
				}
				w := serve(f.s, r)
				if !tc.valid {
					if w.Code != 400 || observed.reads != 0 || f.calls.Load() != beforeSTS || calls.Load() != beforeIAM {
						t.Fatalf("malformed form read body or dispatched: status=%d reads=%d STS=%d IAM=%d", w.Code, observed.reads, f.calls.Load()-beforeSTS, calls.Load()-beforeIAM)
					}
					if f.s.lookup(browser("POST", route, "", c), route != "/signin") != original || original.revoked || original.generation != generation || original.last != last || original.identity != identity || original.credentials != credentials || original.csrf != token || !reflect.DeepEqual(original.cursors, saved) || original.ctx.Err() != nil {
						t.Fatal("encoding refusal consumed or changed original authentication/cursor state")
					}
					// The exact original form remains usable after admission refusal.
					w = serve(f.s, browser("POST", route, body, c))
				} else if observed.reads == 0 {
					t.Fatal("positive control did not read its form")
				}
				wantStatus, wantSTS, wantIAM := 200, beforeSTS, beforeIAM
				switch route {
				case "/signin":
					wantSTS++
				case "/logout":
					wantStatus = 303
				default:
					wantIAM++
				}
				if w.Code != wantStatus || f.calls.Load() != wantSTS || calls.Load() != wantIAM {
					t.Fatalf("original form positive control failed: status=%d STS=%d IAM=%d", w.Code, f.calls.Load(), calls.Load())
				}
			})
		}
	}
}
