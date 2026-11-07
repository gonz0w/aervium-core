// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const account = "123456789012"
const requestID = "0123456789abcdef0123456789abcdef"
const goodXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><UserId>AROATEST:reader</UserId><Account>123456789012</Account><Arn>arn:aws:sts::123456789012:assumed-role/ReadOnly/reader</Arn></GetCallerIdentityResult><ResponseMetadata><RequestId>0123456789abcdef0123456789abcdef</RequestId></ResponseMetadata></GetCallerIdentityResponse>`

var synthetic = Credentials{"fixture-access-id", "fixture-secret-not-real", "fixture-session-token-not-real"}
var csrfInput = regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_-]{43})"`)

type fixture struct {
	s        *Server
	calls    atomic.Int32
	upstream *httptest.Server
	clock    atomic.Int64
}

func newFixture(t *testing.T, handler http.HandlerFunc) *fixture {
	t.Helper()
	f := &fixture{}
	f.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.URL.RequestURI() != "/" || string(body) != identityBody ||
			r.Header.Get("X-Amz-Security-Token") != synthetic.Token || !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/sts/aws4_request") ||
			r.Header.Get("X-Amz-Content-Sha256") != digest([]byte(identityBody)) {
			t.Error("outbound operation/bytes/credential boundary changed")
		}
		if handler != nil {
			handler(w, r)
			return
		}
		writeIdentity(w, goodXML)
	}))
	roots := x509.NewCertPool()
	roots.AddCert(f.upstream.Certificate())
	var err error
	f.s, err = New(Config{Origin: "https://console.example.test", STSOrigin: f.upstream.URL, Account: account, Environment: "Development", Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Store(time.Date(2026, 10, 19, 4, 0, 0, 0, time.UTC).UnixNano())
	f.s.clock = func() time.Time { return time.Unix(0, f.clock.Load()) }
	t.Cleanup(func() { f.s.Close(); f.upstream.Close() })
	return f
}

func writeIdentity(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Header().Set("X-Amzn-Requestid", requestID)
	_, _ = io.WriteString(w, body)
}

func browser(method, path, body string, cookies ...*http.Cookie) *http.Request {
	// Inbound server requests carry origin-form targets; an absolute target is
	// deliberately rejected by the application instead of treated as a proxy.
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: "console.example.test"}
	r.Host = "console.example.test"
	if method == "POST" {
		r.Header.Set("Origin", "https://console.example.test")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}
func serve(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func cookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.Value != "" {
			return c
		}
	}
	t.Fatalf("missing %s", name)
	return nil
}
func csrf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	m := csrfInput.FindStringSubmatch(w.Body.String())
	if len(m) != 2 {
		t.Fatal("missing CSRF form")
	}
	return m[1]
}
func entry(t *testing.T, f *fixture) (*http.Cookie, string) {
	t.Helper()
	w := serve(f.s, browser("GET", "/signin", ""))
	if w.Code != 200 {
		t.Fatalf("entry status %d", w.Code)
	}
	return cookie(t, w, preauthCookie), csrf(t, w)
}
func signIn(t *testing.T, f *fixture) (*http.Cookie, string) {
	t.Helper()
	c, token := entry(t, f)
	values := url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}
	w := serve(f.s, browser("POST", "/signin", values.Encode(), c))
	if w.Code != 200 {
		t.Fatalf("sign-in status %d", w.Code)
	}
	return cookie(t, w, sessionCookie), csrf(t, w)
}

func TestC0ProtectedIdentityLifecycle(t *testing.T) {
	f := newFixture(t, nil)
	c, token := signIn(t, f)
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge != 0 || !c.Expires.IsZero() {
		t.Fatal("cookie policy")
	}
	w := serve(f.s, browser("GET", "/", "", c))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "ReadOnly/reader") || f.calls.Load() != 2 {
		t.Fatal("fresh identity read missing")
	}
	for _, secret := range []string{synthetic.AccessKey, synthetic.Secret, synthetic.Token, c.Value} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("credential/session leak")
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'none'") {
		t.Fatal("security headers")
	}
	w = serve(f.s, browser("POST", "/logout", url.Values{"csrf": {token}}.Encode(), c))
	if w.Code != 303 || f.calls.Load() != 2 {
		t.Fatal("logout must be local")
	}
	w = serve(f.s, browser("GET", "/", "", c))
	if w.Code != 303 || f.calls.Load() != 2 {
		t.Fatal("revoked session reused")
	}
}

func TestC0CSRFRejectsBeforeOutbound(t *testing.T) {
	for _, kind := range []string{"origin-missing", "origin-foreign", "origin-duplicate", "token-missing", "token-wrong", "token-duplicate", "unknown-field", "missing-session-token", "oversize", "wrong-media", "encoded-body", "cookie-duplicate"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, nil)
			c, token := entry(t, f)
			v := url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}
			switch kind {
			case "token-missing":
				v.Del("csrf")
			case "token-wrong":
				v.Set("csrf", strings.Repeat("x", 43))
			case "token-duplicate":
				v.Add("csrf", token)
			case "unknown-field":
				v.Set("endpoint", "https://foreign.invalid")
			case "missing-session-token":
				v.Del("session_token")
			case "oversize":
				v.Set("session_token", strings.Repeat("x", 16<<10))
			}
			r := browser("POST", "/signin", v.Encode(), c)
			r.Header.Set("HX-Request", "true")
			r.Header.Set("X-Forwarded-Host", "console.example.test")
			switch kind {
			case "origin-missing":
				r.Header.Del("Origin")
			case "origin-foreign":
				r.Header.Set("Origin", "https://console.example.test.foreign.invalid")
			case "origin-duplicate":
				r.Header.Add("Origin", "https://console.example.test")
			case "wrong-media":
				r.Header.Set("Content-Type", "text/plain")
			case "encoded-body":
				r.Header.Set("Content-Encoding", "gzip")
			case "cookie-duplicate":
				r.AddCookie(c)
			}
			w := serve(f.s, r)
			if w.Code < 400 || f.calls.Load() != 0 {
				t.Fatalf("invalid form dispatched: %d/%d", w.Code, f.calls.Load())
			}
			for _, s := range []string{synthetic.Secret, synthetic.Token} {
				if strings.Contains(w.Body.String(), s) {
					t.Fatal("failed form leaked secret")
				}
			}
		})
	}
}

func TestC0ChangedPrincipalInvalidatesBeforeAdmission(t *testing.T) {
	for _, kind := range []string{"role", "user-id", "session-name"} {
		t.Run(kind, func(t *testing.T) {
			changed := goodXML
			switch kind {
			case "role":
				changed = strings.Replace(changed, "assumed-role/ReadOnly/reader", "assumed-role/ForeignRole/reader", 1)
			case "user-id":
				changed = strings.Replace(changed, "AROATEST:reader", "AROAOTHER:reader", 1)
			case "session-name":
				changed = strings.ReplaceAll(changed, "reader", "other-reader")
			}
			entered := make(chan struct{})
			release := make(chan struct{}, 1)
			var count atomic.Int32
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if count.Add(1) == 1 {
					writeIdentity(w, goodXML)
					return
				}
				close(entered)
				select {
				case <-release:
					writeIdentity(w, changed)
				case <-r.Context().Done():
				}
			})
			t.Cleanup(func() {
				select {
				case release <- struct{}{}:
				default:
				}
			})
			c, _ := signIn(t, f)
			record := f.s.lookup(browser("GET", "/", "", c), true)
			record.mu.Lock()
			initial := record.identity
			record.mu.Unlock()
			if initial != (Identity{account, "AROATEST:reader", "arn:aws:sts::123456789012:assumed-role/ReadOnly/reader"}) {
				t.Fatal("initial identity was not bound to session")
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- serve(f.s, browser("GET", "/", "", c)) }()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("identity refresh was not held")
			}
			release <- struct{}{}
			select {
			case w := <-done:
				if w.Code != 503 || strings.Contains(w.Body.String(), "arn:aws:") || strings.Contains(w.Body.String(), "AROATEST") || strings.Contains(w.Body.String(), "AROAOTHER") {
					t.Fatal("changed or stale identity admitted")
				}
				cleared := false
				for _, cookie := range w.Result().Cookies() {
					cleared = cleared || (cookie.Name == sessionCookie && cookie.MaxAge == -1)
				}
				if !cleared {
					t.Fatal("changed identity did not clear cookie")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("held refresh did not finish")
			}
			record.mu.Lock()
			dropped := record.revoked && record.credentials == (Credentials{}) && record.identity == (Identity{}) && record.ctx.Err() != nil
			record.mu.Unlock()
			if !dropped || f.s.lookup(browser("GET", "/", "", c), true) != nil {
				t.Fatal("changed identity retained authenticated state")
			}
			if w := serve(f.s, browser("GET", "/", "", c)); w.Code != 303 || f.calls.Load() != 2 {
				t.Fatal("changed-principal session reused or retried")
			}
		})
	}
}

func TestC0PreauthConsumptionAndFixation(t *testing.T) {
	f := newFixture(t, nil)
	c, token := entry(t, f)
	v := url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}
	w := serve(f.s, browser("POST", "/signin", v.Encode(), c))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	auth := cookie(t, w, sessionCookie)
	if auth.Value == c.Value {
		t.Fatal("fixed identifier adopted")
	}
	w = serve(f.s, browser("POST", "/signin", v.Encode(), c))
	if w.Code != 403 || f.calls.Load() != 1 {
		t.Fatal("preauth replay")
	}
	f.s.mu.Lock()
	for _, record := range f.s.sessions {
		if record.key == shaKey(auth.Value) {
			if record.csrf == token {
				t.Fatal("CSRF not rotated")
			}
		}
	}
	f.s.mu.Unlock()
}

func shaKey(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func TestC0SessionExpiryAndRollback(t *testing.T) {
	for _, kind := range []string{"idle", "absolute", "rollback", "preauth"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, nil)
			if kind == "preauth" {
				c, token := entry(t, f)
				f.clock.Add(int64(preauthLimit))
				w := serve(f.s, browser("POST", "/signin", url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode(), c))
				if w.Code != 403 || f.calls.Load() != 0 {
					t.Fatal("expired preauth admitted")
				}
				return
			}
			c, _ := signIn(t, f)
			switch kind {
			case "idle":
				f.clock.Add(int64(idleLimit))
			case "absolute":
				for range 4 {
					f.clock.Add(int64(3 * time.Minute))
					if w := serve(f.s, browser("GET", "/", "", c)); w.Code != 200 {
						t.Fatal(w.Code)
					}
				}
				f.clock.Add(int64(3 * time.Minute))
			case "rollback":
				f.clock.Add(-1)
			}
			before := f.calls.Load()
			w := serve(f.s, browser("GET", "/", "", c))
			if w.Code != 401 || f.calls.Load() != before {
				t.Fatal("expired/regressed session dispatched")
			}
		})
	}
}

func TestC0AssetsDoNotRenewIdle(t *testing.T) {
	f := newFixture(t, nil)
	c, _ := signIn(t, f)
	f.clock.Add(int64(4 * time.Minute))
	if serve(f.s, browser("GET", "/style.css", "", c)).Code != 200 {
		t.Fatal("CSS unavailable")
	}
	f.clock.Add(int64(time.Minute))
	if serve(f.s, browser("GET", "/", "", c)).Code != 401 || f.calls.Load() != 1 {
		t.Fatal("asset renewed session")
	}
}

func TestC0LogoutCancelsHeldRead(t *testing.T) {
	entered := make(chan struct{})
	var calls atomic.Int32
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			writeIdentity(w, goodXML)
			return
		}
		close(entered)
		<-r.Context().Done()
	})
	c, token := signIn(t, f)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- serve(f.s, browser("GET", "/", "", c)) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("read not held")
	}
	if w := serve(f.s, browser("POST", "/logout", url.Values{"csrf": {token}}.Encode(), c)); w.Code != 303 {
		t.Fatal(w.Code)
	}
	select {
	case w := <-done:
		if w.Code != 401 || strings.Contains(w.Body.String(), "ReadOnly/reader") {
			t.Fatal("post-logout identity leaked")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("logout failed to cancel owned work")
	}
}

func TestC0ConcurrentIdentityRejectsWithoutQueue(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var count atomic.Int32
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) > 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		writeIdentity(w, goodXML)
	})
	c, _ := signIn(t, f)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- serve(f.s, browser("GET", "/", "", c)) }()
	<-entered
	if w := serve(f.s, browser("GET", "/", "", c)); w.Code != 503 || f.calls.Load() != 2 {
		t.Fatal("second concurrent read admitted")
	}
	close(release)
	if w := <-done; w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestC0CapacitiesAndClose(t *testing.T) {
	f := newFixture(t, nil)
	for range maxRecords {
		if _, _, err := f.s.allocate(false, Credentials{}); err != nil {
			t.Fatal(err)
		}
	}
	if w := serve(f.s, browser("GET", "/signin", "")); w.Code != 503 || f.calls.Load() != 0 {
		t.Fatal("preauth capacity")
	}
	f.clock.Add(int64(preauthLimit))
	c, token := entry(t, f)
	for range maxRecords {
		if _, _, err := f.s.allocate(true, synthetic); err != nil {
			t.Fatal(err)
		}
	}
	w := serve(f.s, browser("POST", "/signin", url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode(), c))
	if w.Code != 503 || f.calls.Load() != 0 {
		t.Fatal("authenticated capacity dispatched")
	}
	f.s.Close()
	if _, _, err := f.s.allocate(true, synthetic); err == nil {
		t.Fatal("closed store reopened")
	}
}

func TestC0OutboundCapacity(t *testing.T) {
	f := newFixture(t, nil)
	c, token := entry(t, f)
	for range cap(f.s.outbound) {
		f.s.outbound <- struct{}{}
	}
	w := serve(f.s, browser("POST", "/signin", url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode(), c))
	if w.Code != 503 || f.calls.Load() != 0 {
		t.Fatal("outbound queued")
	}
	for range cap(f.s.outbound) {
		<-f.s.outbound
	}
}

func TestC0InvalidIdentityNeverCreatesSession(t *testing.T) {
	for _, kind := range []string{"account", "user-arn", "role-session-name", "malformed", "duplicate", "namespace", "extra-field", "request-id", "oversize", "upstream-denial", "redirect"} {
		t.Run(kind, func(t *testing.T) {
			body := goodXML
			switch kind {
			case "account":
				body = strings.ReplaceAll(body, account, "999999999999")
			case "user-arn":
				body = strings.Replace(body, "sts::123456789012:assumed-role/ReadOnly/reader", "iam::123456789012:user/reader", 1)
			case "role-session-name":
				body = strings.Replace(body, "AROATEST:reader", "AROATEST:other", 1)
			case "malformed":
				body = "<broken>"
			case "duplicate":
				body = strings.Replace(body, "<Account>", "<Account>123456789012</Account><Account>", 1)
			case "namespace":
				body = strings.ReplaceAll(body, stsNamespace, "https://foreign.invalid/")
			case "extra-field":
				body = strings.Replace(body, "</GetCallerIdentityResult>", "<Secret>hidden</Secret></GetCallerIdentityResult>", 1)
			case "oversize":
				body = strings.Repeat("x", (1<<20)+1)
			}
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if kind == "upstream-denial" {
					w.WriteHeader(403)
					_, _ = io.WriteString(w, synthetic.Secret)
					return
				}
				if kind == "redirect" {
					http.Redirect(w, r, "https://foreign.invalid/", http.StatusTemporaryRedirect)
					return
				}
				if kind == "request-id" {
					w.Header().Set("Content-Type", "text/xml")
					w.Header().Set("X-Amzn-Requestid", strings.Repeat("a", 32))
					_, _ = io.WriteString(w, body)
					return
				}
				writeIdentity(w, body)
			})
			c, token := entry(t, f)
			w := serve(f.s, browser("POST", "/signin", url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode(), c))
			if w.Code != 503 || f.calls.Load() != 1 {
				t.Fatalf("invalid upstream admitted/retried: %d/%d", w.Code, f.calls.Load())
			}
			f.s.mu.Lock()
			n := len(f.s.sessions)
			f.s.mu.Unlock()
			if n != 0 {
				t.Fatal("invalid identity allocated session")
			}
			if strings.Contains(w.Body.String(), synthetic.Secret) {
				t.Fatal("raw error leaked")
			}
		})
	}
}

func TestC0TrustOriginAndProxy(t *testing.T) {
	f := newFixture(t, nil)
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	if _, err := f.s.api.read(context.Background(), synthetic, f.s.clock()); err != nil {
		t.Fatal("ambient proxy used")
	}
	bad, err := newIdentityClient(f.upstream.URL, account, x509.NewCertPool())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.read(context.Background(), synthetic, f.s.clock()); err == nil {
		t.Fatal("untrusted TLS accepted")
	}
	for _, u := range []string{"http://sts.example.test", "https://sts.example.test/", "https://user@sts.example.test", "https://sts.example.test?endpoint=x", "https://STS.example.test", "https://sts.example.test/#x", "https://sts.example.test/%2f"} {
		if _, err := newIdentityClient(u, account, x509.NewCertPool()); err == nil {
			t.Fatalf("invalid origin accepted %q", u)
		}
	}
	if _, err := newIdentityClient(f.upstream.URL, account, nil); err == nil {
		t.Fatal("ambient roots accepted")
	}
}

func TestC0ConsoleCanonicalPort(t *testing.T) {
	for _, port := range []string{":443", ":0443", ":08443", ":00001"} {
		t.Run("reject"+port, func(t *testing.T) {
			_, err := New(Config{Origin: "https://console.example.test" + port,
				STSOrigin: "https://sts.example.test", Account: account,
				Environment: "Development", Roots: x509.NewCertPool()})
			if err == nil {
				t.Fatal("accepted a Console port spelling a browser will normalize")
			}
		})
	}
	for _, port := range []string{"", ":1", ":8443", ":65535"} {
		t.Run("accept"+port, func(t *testing.T) {
			origin := "https://console.example.test" + port
			s, err := New(Config{Origin: origin, STSOrigin: "https://sts.example.test",
				Account: account, Environment: "Development", Roots: x509.NewCertPool()})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.config.Origin != origin || s.origin.Host != "console.example.test"+port {
				t.Fatal("trusted origin was rewritten")
			}
			r := browser("GET", "/signin", "")
			r.Host += port
			if w := serve(s, r); w.Code != http.StatusOK {
				t.Fatalf("canonical origin GET rejected: %d", w.Code)
			}
			// An empty form reaches form validation, proving exact Host/Origin
			// admission without issuing credentials or contacting an API.
			r = browser("POST", "/signin", "")
			r.Host += port
			r.Header.Set("Origin", origin)
			if w := serve(s, r); w.Code != http.StatusBadRequest {
				t.Fatalf("canonical origin POST rejected: %d", w.Code)
			}
		})
	}
}

func TestC0ConsoleCanonicalHost(t *testing.T) {
	for _, host := range []string{"127.1", "2130706433", "0177.0.0.1", "0xffffffff",
		"example.123", "[0:0::1]", "[::ffff:127.0.0.1]", "::1", "[not-an-ip]", "[127.0.0.1]"} {
		t.Run("reject"+host, func(t *testing.T) {
			_, err := New(Config{Origin: "https://" + host,
				STSOrigin: "https://sts.example.test", Account: account,
				Environment: "Development", Roots: x509.NewCertPool()})
			if err == nil {
				t.Fatal("accepted a Console host outside canonical address spelling")
			}
		})
	}
	for _, host := range []string{"console.example.test", "127.0.0.1", "255.255.255.255",
		"[::1]", "[2001:db8::1]", "[::ffff:7f00:1]", "[::ffff:0:0]"} {
		t.Run("accept"+host, func(t *testing.T) {
			origin := "https://" + host
			s, err := New(Config{Origin: origin, STSOrigin: "https://sts.example.test",
				Account: account, Environment: "Development", Roots: x509.NewCertPool()})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if s.config.Origin != origin || s.origin.Host != host {
				t.Fatal("trusted origin was rewritten")
			}
		})
	}
}

func TestC0ConsoleOriginRulesDoNotChangeSTS(t *testing.T) {
	for _, origin := range []string{"https://sts.example.test:443", "https://sts.example.test:08443"} {
		s, err := New(Config{Origin: "https://console.example.test", STSOrigin: origin,
			Account: account, Environment: "Development", Roots: x509.NewCertPool()})
		if err != nil {
			t.Fatal("browser-only rules changed the configured STS target", err)
		}
		s.Close()
	}
}

func TestC0RequestBoundary(t *testing.T) {
	f := newFixture(t, nil)
	for _, kind := range []string{"cleartext", "wrong-host", "wrong-sni", "forwarded", "query", "encoded-path", "upgrade", "method", "get-body", "header-limit", "iam"} {
		t.Run(kind, func(t *testing.T) {
			r := browser("GET", "/signin", "")
			switch kind {
			case "cleartext":
				r.TLS = nil
				r.Header.Set("X-Forwarded-Proto", "https")
			case "wrong-host":
				r.Host = "foreign.invalid"
			case "wrong-sni":
				r.TLS.ServerName = "foreign.invalid"
			case "forwarded":
				r.TLS = nil
				r.Header.Set("Forwarded", "proto=https;host=console.example.test")
			case "query":
				r.URL.RawQuery = "endpoint=https://foreign.invalid"
			case "encoded-path":
				r.URL.RawPath = "/%73ignin"
			case "upgrade":
				r.Header.Set("Upgrade", "websocket")
			case "method":
				r.Method = "DELETE"
			case "get-body":
				r.ContentLength = 1
			case "header-limit":
				r.Header.Set("X-Large", strings.Repeat("x", 16<<10))
			case "iam":
				r.URL.Path = "/users"
			}
			if w := serve(f.s, r); w.Code < 400 || f.calls.Load() != 0 {
				t.Fatal("request boundary bypass")
			}
		})
	}
}

func TestC0LogoutCSRFAndGET(t *testing.T) {
	f := newFixture(t, nil)
	c, token := signIn(t, f)
	before := f.calls.Load()
	for _, r := range []*http.Request{browser("GET", "/logout", "", c), browser("POST", "/logout", "csrf=bad", c)} {
		if w := serve(f.s, r); w.Code < 400 {
			t.Fatal("invalid logout accepted")
		}
	}
	if f.calls.Load() != before {
		t.Fatal("logout issued API call")
	}
	w := serve(f.s, browser("POST", "/logout", url.Values{"csrf": {token}}.Encode(), c))
	if w.Code != 303 {
		t.Fatal("valid logout failed")
	}
}

func TestC0EscapingAndNoScripts(t *testing.T) {
	f := newFixture(t, nil)
	f.s.config.Environment = `<script>alert("label")</script>`
	w := serve(f.s, browser("GET", "/signin", ""))
	if strings.Contains(w.Body.String(), "<script") || !strings.Contains(w.Body.String(), "&lt;script&gt;") {
		t.Fatal("label became executable markup")
	}
	if strings.Contains(w.Body.String(), "htmx") || strings.Contains(w.Body.String(), "<script") {
		t.Fatal("unadmitted script asset")
	}
}

func TestC0HTTPServerCeilings(t *testing.T) {
	f := newFixture(t, nil)
	s := f.s.HTTPServer("127.0.0.1:8443")
	if s.ReadTimeout != 10*time.Second || s.WriteTimeout != 10*time.Second || s.MaxHeaderBytes != 16<<10 || s.TLSConfig.MinVersion != tls.VersionTLS12 || len(s.TLSNextProto) != 0 {
		t.Fatal("serving ceilings")
	}
}

func TestC0RealHTTPSForms(t *testing.T) {
	f := newFixture(t, nil)
	web := httptest.NewUnstartedServer(f.s)
	web.Config = f.s.HTTPServer("")
	origin := "https://" + web.Listener.Addr().String()
	f.s.config.Origin = origin
	f.s.origin, _ = url.Parse(origin)
	web.StartTLS()
	defer web.Close()
	client := web.Client()
	client.Jar, _ = cookiejar.New(nil)
	response, err := client.Get(web.URL + "/signin")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 {
		t.Fatal("HTTPS entry failed")
	}
	match := csrfInput.FindStringSubmatch(string(body))
	if len(match) != 2 {
		t.Fatal("HTTPS form missing CSRF")
	}
	values := url.Values{"csrf": {match[1]}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}
	r, _ := http.NewRequest("POST", web.URL+"/signin", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", web.URL)
	response, err = client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || !strings.Contains(string(body), "ReadOnly/reader") || f.calls.Load() != 1 {
		t.Fatal("HTTPS authenticated form failed")
	}
	response, err = client.Get(web.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || f.calls.Load() != 2 {
		t.Fatal("HTTPS secure cookie not reused")
	}
}

type heldTransport func(*http.Request) (*http.Response, error)

func (f heldTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestC0LateResponseCannotReviveSession(t *testing.T) {
	for _, kind := range []string{"logout", "idle-expiry", "clock-rollback", "close"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, nil)
			c, token := signIn(t, f)
			entered := make(chan struct{})
			release := make(chan struct{})
			f.s.api.client.Transport = heldTransport(func(r *http.Request) (*http.Response, error) {
				close(entered)
				<-release
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/xml"}, "X-Amzn-Requestid": {requestID}}, Body: io.NopCloser(strings.NewReader(goodXML)), Request: r}, nil
			})
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- serve(f.s, browser("GET", "/", "", c)) }()
			<-entered
			switch kind {
			case "logout":
				if w := serve(f.s, browser("POST", "/logout", url.Values{"csrf": {token}}.Encode(), c)); w.Code != 303 {
					t.Fatal(w.Code)
				}
			case "idle-expiry":
				f.clock.Add(int64(idleLimit))
			case "clock-rollback":
				f.clock.Add(-1)
			case "close":
				f.s.Close()
			}
			close(release)
			select {
			case w := <-done:
				if w.Code != 401 || strings.Contains(w.Body.String(), "ReadOnly/reader") {
					t.Fatal("late identity revived session")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("late request did not finish")
			}
		})
	}
}

func TestC0CSRFPrecedesCredentialDecoding(t *testing.T) {
	f := newFixture(t, nil)
	c, token := entry(t, f)
	malformed := "csrf=" + strings.Repeat("x", 43) + "&access_key=fixture-access-id&secret=%zz&session_token=fixture-session-token-not-real"
	if w := serve(f.s, browser("POST", "/signin", malformed, c)); w.Code != 403 || f.calls.Load() != 0 {
		t.Fatal("credential parsing preceded invalid CSRF rejection")
	}
	malformed = strings.Replace(malformed, strings.Repeat("x", 43), token, 1)
	if w := serve(f.s, browser("POST", "/signin", malformed, c)); w.Code != 400 || f.calls.Load() != 0 {
		t.Fatal("invalid credential encoding admitted after valid CSRF")
	}
}
