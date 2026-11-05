// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestC0IdentityContentEncodingAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		valid  bool
	}{
		{"absent", nil, true},
		{"single-empty", []string{""}, true},
		{"encoded", []string{"gzip"}, false},
		{"empty-then-encoded", []string{"", "gzip"}, false},
		{"encoded-then-empty", []string{"gzip", ""}, false},
		{"two-empty", []string{"", ""}, false},
	} {
		for _, refresh := range []bool{false, true} {
			stage := "signin"
			if refresh {
				stage = "refresh"
			}
			t.Run(tc.name+"/"+stage, func(t *testing.T) {
				var apply atomic.Bool
				f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
					if apply.Load() {
						for _, value := range tc.values {
							w.Header().Add("Content-Encoding", value)
						}
					}
					writeIdentity(w, goodXML)
				})
				var c *http.Cookie
				var target *record
				if refresh {
					c, _ = signIn(t, f)
					target = f.s.lookup(browser("GET", "/", "", c), true)
				}
				apply.Store(true)
				var w *httptest.ResponseRecorder
				if refresh {
					w = serve(f.s, browser("GET", "/", "", c))
				} else {
					pre, token := entry(t, f)
					values := url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}
					w = serve(f.s, browser("POST", "/signin", values.Encode(), pre))
				}
				calls := int32(1)
				if refresh {
					calls++
				}
				if f.calls.Load() != calls {
					t.Fatal("identity response caused a retry")
				}
				if tc.valid {
					if w.Code != 200 || !strings.Contains(w.Body.String(), "ReadOnly/reader") || len(f.s.sessions) != 1 {
						t.Fatal("valid identity response rejected")
					}
					return
				}
				if w.Code != 503 || strings.Contains(w.Body.String(), "ReadOnly/reader") || len(f.s.sessions) != 0 {
					t.Fatalf("malformed encoding retained identity/session: status=%d sessions=%d", w.Code, len(f.s.sessions))
				}
				if refresh && (!target.revoked || target.credentials != (Credentials{}) || target.identity != (Identity{})) {
					t.Fatal("failed refresh retained sensitive state")
				}
				for _, value := range []string{synthetic.AccessKey, synthetic.Secret, synthetic.Token} {
					if strings.Contains(w.Body.String(), value) {
						t.Fatal("credential entered error output")
					}
				}
			})
		}
	}
}

func TestC0SignerIndependentVector(t *testing.T) {
	r, _ := http.NewRequest("POST", "https://sts.example.test/", strings.NewReader(identityBody))
	sign(r, synthetic, time.Date(2026, 10, 19, 4, 0, 0, 0, time.UTC))
	// Independently calculated with Python hashlib/hmac from the AWS canonical
	// request algorithm. The fixture strings are not valid cloud credentials.
	data, err := os.ReadFile("testdata/sts-signing-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Signature     string `json:"signature"`
		CanonicalHash string `json:"canonical_sha256"`
	}
	if json.Unmarshal(data, &vector) != nil || len(vector.Signature) != 64 || vector.CanonicalHash != "290f7af815c6e86b82465ad0275f74c95c52dab7dabf013cb58da1bcc098b627" {
		t.Fatal("independent vector missing")
	}
	expected := "AWS4-HMAC-SHA256 Credential=fixture-access-id/20261019/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=" + vector.Signature
	if r.Header.Get("Authorization") != expected || r.Header.Get("X-Amz-Date") != "20261019T040000Z" {
		t.Fatal("independent signature vector mismatch")
	}
}

func TestC0EnvelopeStrictness(t *testing.T) {
	for _, body := range []string{goodXML, `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + goodXML, "<!--comment-->" + goodXML} {
		if _, err := parseIdentity([]byte(body), requestID, account); err != nil {
			t.Fatal("valid envelope rejected")
		}
	}
	bad := []string{
		goodXML + goodXML, "junk" + goodXML, goodXML + "junk",
		`<!DOCTYPE x [<!ENTITY x "payload">]>` + goodXML,
		`<?other data?>` + goodXML,
		`<?xml version="1.0" encoding="UTF-8"?><?xml version="1.0" encoding="UTF-8"?>` + goodXML,
		strings.Replace(goodXML, "<Account>", "<Account unexpected=\"x\">", 1),
		strings.Replace(goodXML, "<Account>", "<Account><Nested/>", 1),
		strings.Replace(goodXML, "<GetCallerIdentityResult>", "<GetCallerIdentityResult>mixed", 1),
		strings.Replace(goodXML, "<ResponseMetadata>", "<ResponseMetadata/><ResponseMetadata>", 1),
		strings.Replace(goodXML, "<UserId>AROATEST:reader</UserId>", "", 1),
		strings.Replace(goodXML, "<UserId>AROATEST:reader</UserId>", "<UserId>AROATEST:reader</UserId><UserId>AROATEST:reader</UserId>", 1),
		strings.Replace(goodXML, "</GetCallerIdentityResult>", "<Unknown/></GetCallerIdentityResult>", 1),
		strings.Replace(goodXML, "<Account>", "<Account xmlns=\"https://foreign.invalid\">", 1),
		strings.Replace(goodXML, "123456789012</Account>", " 123456789012</Account>", 1),
		strings.Replace(goodXML, "AROATEST:reader", "AROATEST:wrong", 1),
		strings.Replace(goodXML, "<Arn>", "<Arn>"+strings.Repeat("x", 2049), 1),
	}
	for i, body := range bad {
		if _, err := parseIdentity([]byte(body), requestID, account); err == nil {
			t.Fatalf("invalid envelope %d admitted", i)
		}
	}
	if _, err := parseIdentity([]byte(goodXML), "invalid", account); err == nil {
		t.Fatal("request ID not bound")
	}
}

func TestC0CredentialShape(t *testing.T) {
	for _, c := range []Credentials{{}, {synthetic.AccessKey, synthetic.Secret, ""}, {synthetic.AccessKey, "x\ny", synthetic.Token}, {"key/override", synthetic.Secret, synthetic.Token}, {synthetic.AccessKey, synthetic.Secret, strings.Repeat("x", 8193)}} {
		if c.valid() {
			t.Fatal("invalid tuple accepted")
		}
	}
}

func TestC0WrongTLSNameAndExpiredCertificate(t *testing.T) {
	f := newFixture(t, nil)
	for _, kind := range []string{"wrong-name", "expired"} {
		t.Run(kind, func(t *testing.T) {
			client, err := newIdentityClient(f.upstream.URL, account, f.s.api.client.Transport.(*http.Transport).TLSClientConfig.RootCAs)
			if err != nil {
				t.Fatal(err)
			}
			transport := client.client.Transport.(*http.Transport)
			if kind == "wrong-name" {
				transport.TLSClientConfig.ServerName = "foreign.invalid"
			} else {
				transport.TLSClientConfig.Time = func() time.Time { return f.upstream.Certificate().NotAfter.Add(time.Hour) }
			}
			if _, err := client.read(context.Background(), synthetic, f.s.clock()); err == nil {
				t.Fatal("invalid TLS peer accepted")
			}
		})
	}
	if f.calls.Load() != 0 {
		t.Fatal("TLS rejection sent API credentials")
	}
}

func TestC0TimeoutDoesNotRetry(t *testing.T) {
	f := newFixture(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	f.s.api.client.Timeout = 50 * time.Millisecond
	c, token := entry(t, f)
	w := serve(f.s, browser("POST", "/signin", url.Values{"csrf": {token}, "access_key": {synthetic.AccessKey}, "secret": {synthetic.Secret}, "session_token": {synthetic.Token}}.Encode(), c))
	if w.Code != 503 || f.calls.Load() != 1 {
		t.Fatal("timeout retried/admitted")
	}
}

func TestC0UpstreamFailureInvalidatesWithoutStaleResult(t *testing.T) {
	var count atomic.Int32
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) == 1 {
			writeIdentity(w, goodXML)
		} else {
			w.WriteHeader(403)
		}
	})
	c, _ := signIn(t, f)
	w := serve(f.s, browser("GET", "/", "", c))
	if w.Code != 503 || strings.Contains(w.Body.String(), "ReadOnly/reader") {
		t.Fatal("stale identity rendered")
	}
	if w = serve(f.s, browser("GET", "/", "", c)); w.Code != 303 || f.calls.Load() != 2 {
		t.Fatal("failed session retained")
	}
}

func TestC0RestartRejectsOldCookie(t *testing.T) {
	f := newFixture(t, nil)
	c, _ := signIn(t, f)
	other, err := New(Config{Origin: f.s.config.Origin, STSOrigin: f.upstream.URL, Account: account, Environment: "Development", Roots: f.s.api.client.Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if w := serve(other, browser("GET", "/", "", c)); w.Code != 303 || f.calls.Load() != 1 {
		t.Fatal("old cookie reconstructed session")
	}
}

func FuzzIdentityEnvelope(f *testing.F) {
	f.Add([]byte(goodXML))
	f.Add([]byte("<broken>"))
	f.Add([]byte(`<!DOCTYPE x>` + goodXML))
	f.Fuzz(func(t *testing.T, body []byte) {
		identity, err := parseIdentity(body, requestID, account)
		if err == nil && (identity.Account != account || !roleIdentityPattern.MatchString(identity.ARN) || !userIDPattern.MatchString(identity.UserID)) {
			t.Fatal("accepted identity escaped trusted context")
		}
	})
}
