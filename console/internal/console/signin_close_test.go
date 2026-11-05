// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestC0PendingSignInCancellationAndClose(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		requests             int
		closeServer, ignores bool
	}{
		{"close-cancels-all-pending", 2, true, false},
		{"close-rejects-late-success", 1, true, true},
		{"browser-cancellation", 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			entered := make(chan context.Context, tc.requests)
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			var calls atomic.Int32
			f.s.api.client.Transport = heldTransport(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				entered <- r.Context()
				if !tc.ignores {
					select {
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-release:
					}
				} else {
					<-release
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/xml"}, "X-Amzn-Requestid": {requestID}}, Body: io.NopCloser(strings.NewReader(goodXML)), Request: r}, nil
			})
			done := make(chan *httptest.ResponseRecorder, tc.requests)
			var cancels []context.CancelFunc
			var cookies []*http.Cookie
			var bodies []string
			for range tc.requests {
				c, csrf := entry(t, f)
				body := url.Values{"csrf": {csrf}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode()
				r := browser("POST", "/signin", body, c)
				ctx, cancel := context.WithCancel(r.Context())
				cancels = append(cancels, cancel)
				t.Cleanup(cancel)
				cookies, bodies = append(cookies, c), append(bodies, body)
				go func() { done <- serve(f.s, r.WithContext(ctx)) }()
			}
			contexts := make([]context.Context, 0, tc.requests)
			for range tc.requests {
				select {
				case ctx := <-entered:
					contexts = append(contexts, ctx)
				case <-time.After(2 * time.Second):
					t.Fatal("pending sign-in did not enter its only STS call")
				}
			}
			f.s.mu.Lock()
			pending, sessions, preauth := f.s.pending, len(f.s.sessions), len(f.s.preauth)
			f.s.mu.Unlock()
			if pending != tc.requests || sessions != 0 || preauth != 0 || len(f.s.outbound) != tc.requests {
				t.Fatal("fixture did not hold initial sign-ins after pre-auth consumption")
			}
			if tc.closeServer {
				f.s.Close()
			} else {
				for _, cancel := range cancels {
					cancel()
				}
			}
			allCancelled := true
			for _, ctx := range contexts {
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
					allCancelled = false
					t.Error("termination did not cancel the pending sign-in STS context")
				}
			}
			if tc.ignores {
				select {
				case <-done:
					t.Fatal("ignoring transport was not held across Close")
				default:
				}
			}
			if tc.ignores || !allCancelled {
				unblock()
			}
			for range tc.requests {
				select {
				case w := <-done:
					if w.Code != 503 {
						t.Fatalf("terminated initial sign-in returned %d", w.Code)
					}
					for _, value := range []string{synthetic.AccessKey, synthetic.Secret, synthetic.Token, "ReadOnly/reader", "AROATEST:reader"} {
						if strings.Contains(w.Body.String(), value) {
							t.Fatal("terminated sign-in published credentials or identity")
						}
					}
					for _, cookie := range w.Result().Cookies() {
						if cookie.Name == sessionCookie && cookie.Value != "" {
							t.Fatal("terminated sign-in issued an authenticated cookie")
						}
					}
				case <-time.After(2 * time.Second):
					t.Fatal("terminated pending sign-in did not drain")
				}
			}
			unblock()
			f.s.mu.Lock()
			pending, sessions, preauth = f.s.pending, len(f.s.sessions), len(f.s.preauth)
			f.s.mu.Unlock()
			if pending != 0 || sessions != 0 || preauth != 0 || len(f.s.outbound) != 0 || len(f.s.handlers) != 0 || calls.Load() != int32(tc.requests) || f.calls.Load() != 0 {
				t.Fatal("terminated sign-ins retained state/slots or retried")
			}
			for i, cookie := range cookies {
				w := serve(f.s, browser("POST", "/signin", bodies[i], cookie))
				if w.Code != 403 || calls.Load() != int32(tc.requests) {
					t.Fatal("consumed pre-auth form restarted terminated sign-in")
				}
			}
			if tc.closeServer {
				f.s.Close()
				if w := serve(f.s, browser("GET", "/signin", "")); w.Code != 503 {
					t.Fatal("closed Console admitted a new sign-in form")
				}
			}
		})
	}
}
