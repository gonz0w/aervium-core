// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestC0SignInEntryChecksOriginalSessionLifetime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		absolute bool
		advance  time.Duration
		expired  bool
	}{
		{"idle-boundary", false, idleLimit, true},
		{"idle-before-boundary", false, idleLimit - time.Nanosecond, false},
		{"absolute-boundary", true, 3 * time.Minute, true},
		{"absolute-before-boundary", true, 3*time.Minute - time.Nanosecond, false},
		{"clock-rollback", false, -time.Nanosecond, true},
		{"active-session", false, time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
				return userReply(200, listEnvelope(false, listUserZed, `<IsTruncated>true</IsTruncated><Marker>entry-cursor-private</Marker>`)), nil
			})
			c, originalCSRF := signIn(t, f)
			if tc.absolute {
				// Keep real admitted activity current so only absolute expiry
				// decides the boundary at fifteen minutes.
				for range 3 {
					f.clock.Add(int64(4 * time.Minute))
					if w := serve(f.s, browser("GET", "/", "", c)); w.Code != 200 {
						t.Fatal("fixture could not maintain active original session")
					}
				}
			}
			w := serve(f.s, browser("POST", "/iam/users", listStart(originalCSRF, "/team/"), c))
			handle := pageHandle(t, w)
			original := f.s.lookup(browser("GET", "/signin", "", c), true)
			created, last, generation := original.created, original.last, original.generation
			cursor := original.cursors[handle]
			// A separately issued pre-auth cookie must also rotate when an
			// expired authenticated browser explicitly asks to sign in again.
			previous, previousCSRF := entry(t, f)
			previousRecord := f.s.lookup(browser("GET", "/signin", "", previous), false)
			f.clock.Add(int64(tc.advance))
			beforeSTS, beforeIAM := f.calls.Load(), calls.Load()
			w = serve(f.s, browser("GET", "/signin", "", c, previous))
			if f.calls.Load() != beforeSTS || calls.Load() != beforeIAM || original.last != last || original.created != created {
				t.Fatal("sign-in entry performed API work or renewed the original session")
			}
			if !tc.expired {
				if w.Code != 303 || w.Header().Get("Location") != "/" || len(w.Result().Cookies()) != 0 || original.revoked || original.generation != generation || original.csrf != originalCSRF || original.credentials != synthetic || !reflect.DeepEqual(original.cursors[handle], cursor) || len(f.s.sessions) != 1 {
					t.Fatal("active-session entry failed to preserve its existing redirect and state")
				}
				return
			}
			if w.Code != 200 || !strings.Contains(w.Body.String(), `name="access_key"`) || w.Header().Get("Location") != "" {
				t.Fatalf("expired sign-in entry did not render a fresh form: %d", w.Code)
			}
			newCookie, newCSRF := cookie(t, w, preauthCookie), csrf(t, w)
			if newCookie.Value == previous.Value || newCSRF == previousCSRF || newCSRF == originalCSRF {
				t.Fatal("expired sign-in reused prior authentication tokens")
			}
			cleared := false
			for _, returned := range w.Result().Cookies() {
				if returned.Name == sessionCookie && returned.Value == "" && returned.MaxAge == -1 && returned.Secure && returned.HttpOnly && returned.SameSite == http.SameSiteStrictMode && returned.Path == "/" && returned.Domain == "" {
					cleared = true
				}
			}
			if !cleared || !original.revoked || original.generation != generation+1 || original.credentials != (Credentials{}) || original.identity != (Identity{}) || original.csrf != "" || len(original.cursors) != 0 || original.ctx.Err() == nil || !previousRecord.revoked || len(f.s.sessions) != 0 || len(f.s.preauth) != 1 {
				t.Fatal("expired entry retained original credentials/cursor/authentication state")
			}
			for _, value := range []string{synthetic.AccessKey, synthetic.Secret, synthetic.Token, c.Value, previous.Value, originalCSRF, previousCSRF, "ReadOnly/reader", "entry-cursor-private", handle} {
				if strings.Contains(w.Body.String(), value) {
					t.Fatal("fresh entry exposed old identity, credential or cursor state")
				}
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("fresh sign-in form lost its sensitive response boundary")
			}
			oldForm := url.Values{"csrf": {previousCSRF}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}
			if w = serve(f.s, browser("POST", "/signin", oldForm.Encode(), previous)); w.Code != 403 || f.calls.Load() != beforeSTS || calls.Load() != beforeIAM {
				t.Fatal("previous pre-auth form remained usable after entry rotation")
			}
			freshForm := url.Values{"csrf": {newCSRF}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}
			w = serve(f.s, browser("POST", "/signin", freshForm.Encode(), newCookie))
			if w.Code != 200 || cookie(t, w, sessionCookie).Value == c.Value || f.calls.Load() != beforeSTS+1 || calls.Load() != beforeIAM || len(f.s.sessions) != 1 || len(f.s.preauth) != 0 {
				t.Fatal("fresh entry form could not establish a new independently verified session")
			}
		})
	}
}
