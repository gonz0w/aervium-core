// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const goodUserXML = `<GetUserResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetUserResult><User><Path>/team/</Path><UserName>Reader</UserName><UserId>AIDAINDEPENDENT01</UserId><Arn>arn:aws:iam::123456789012:user/team/Reader</Arn><CreateDate>2026-10-01T01:02:03Z</CreateDate></User></GetUserResult><ResponseMetadata><RequestId>0123456789abcdef0123456789abcdef</RequestId></ResponseMetadata></GetUserResponse>`

func userErrorXML(code string) string {
	return `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>` + code + `</Code><Message>raw-error-sentinel &lt;script&gt;</Message></Error><RequestId>0123456789abcdef0123456789abcdef</RequestId></ErrorResponse>`
}

func userReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"text/xml; charset=utf-8"}, "X-Amzn-Requestid": {requestID}}, Body: io.NopCloser(strings.NewReader(body))}
}

func userFixture(t *testing.T, handler heldTransport) (*fixture, *atomic.Int32) {
	t.Helper()
	f := newFixture(t, nil)
	api, err := newIAMClient("https://iam.example.test", account, x509.NewCertPool())
	if err != nil {
		t.Fatal(err)
	}
	calls := &atomic.Int32{}
	api.client.Transport = heldTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.Scheme != "https" || r.URL.Host != "iam.example.test" || r.URL.RequestURI() != "/" || r.Method != "POST" {
			t.Error("IAM destination/method changed")
		}
		if handler != nil {
			return handler(r)
		}
		return userReply(200, goodUserXML), nil
	})
	f.s.iam = api
	return f, calls
}

func lookupBody(csrf, name string) string {
	return url.Values{"csrf": {csrf}, "user_name": {name}}.Encode()
}

func TestC02LiteralIAMRequestAndIndependentSignature(t *testing.T) {
	data, err := os.ReadFile("testdata/iam-signing-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Body          string `json:"body"`
		BodyHash      string `json:"body_sha256"`
		CanonicalHash string `json:"canonical_sha256"`
		Signature     string `json:"signature"`
	}
	if json.Unmarshal(data, &vector) != nil || len(vector.Signature) != 64 || vector.CanonicalHash != "fc9435f45d8b04c00399d97aa2f65e9e2724dc4f99d864aa43e73557a81da230" {
		t.Fatal("independent vector unavailable")
	}
	f, calls := userFixture(t, func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		literal := "Action=GetUser&UserName=Lookup%2BUser%3D%40.test&Version=2010-05-08"
		if err != nil || string(body) != literal || vector.Body != literal ||
			r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Accept-Encoding") != "identity" ||
			r.Header.Get("X-Amz-Content-Sha256") != vector.BodyHash || r.Header.Get("X-Amz-Date") != "20261019T040000Z" ||
			r.Header.Get("X-Amz-Security-Token") != synthetic.Token {
			t.Error("literal IAM bytes/signature inputs differ")
		}
		expected := "AWS4-HMAC-SHA256 Credential=fixture-access-id/20261019/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=" + vector.Signature
		if r.Header.Get("Authorization") != expected {
			t.Error("complete independent IAM signature differs")
		}
		return userReply(200, strings.ReplaceAll(goodUserXML, "Reader", "Lookup+User=@.test")), nil
	})
	c, token := signIn(t, f)
	w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Lookup+User=@.test"), c))
	if w.Code != 200 || calls.Load() != 1 || f.calls.Load() != 1 || !strings.Contains(html.UnescapeString(w.Body.String()), "Lookup+User=@.test") {
		t.Fatalf("one-call metadata lookup failed: %d/%d/%d", w.Code, calls.Load(), f.calls.Load())
	}
}

func TestC02UserFormAndSuccessProjection(t *testing.T) {
	f, calls := userFixture(t, nil)
	c, token := signIn(t, f)
	record := f.s.lookup(browser("GET", "/", "", c), true)
	last := record.last
	f.clock.Add(int64(time.Minute))
	w := serve(f.s, browser("GET", "/iam/user", "", c))
	if w.Code != 200 || calls.Load() != 0 || f.calls.Load() != 1 || record.last != last || !strings.Contains(w.Body.String(), `for="user-name"`) {
		t.Fatal("GET performed work or renewed activity")
	}
	w = serve(f.s, browser("POST", "/iam/user", lookupBody(token, "reader"), c))
	if w.Code != 200 || calls.Load() != 1 || !strings.Contains(w.Body.String(), "AIDAINDEPENDENT01") || !strings.Contains(w.Body.String(), "Read at") ||
		!strings.Contains(w.Body.String(), "Reader</h2>") || !record.last.After(last) {
		t.Fatal("fresh typed user projection missing")
	}
	for _, forbidden := range []string{synthetic.AccessKey, synthetic.Secret, synthetic.Token, "<script", "raw-error-sentinel", "GetUserResponse"} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Fatal("forbidden response content")
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'none'") {
		t.Fatal("sensitive page headers changed")
	}
}

func TestC02InvalidAdmissionMakesNoIAMCall(t *testing.T) {
	for _, name := range []string{"", " Reader", "Reader ", "bad/name", "reader%2B", "用户", strings.Repeat("a", 129)} {
		t.Run(name, func(t *testing.T) {
			f, calls := userFixture(t, nil)
			c, token := signIn(t, f)
			if w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, name), c)); w.Code != 400 || calls.Load() != 0 {
				t.Fatal("invalid name dispatched")
			}
		})
	}
	for _, kind := range []string{"csrf", "origin", "session", "extra", "duplicate", "query", "method", "percent"} {
		t.Run(kind, func(t *testing.T) {
			f, calls := userFixture(t, nil)
			c, token := signIn(t, f)
			r := browser("POST", "/iam/user", lookupBody(token, "Reader"), c)
			switch kind {
			case "csrf":
				r = browser("POST", "/iam/user", lookupBody("wrong", "Reader"), c)
			case "origin":
				r.Header.Set("Origin", "https://foreign.example.test")
			case "session":
				r.Header.Del("Cookie")
			case "extra":
				r = browser("POST", "/iam/user", lookupBody(token, "Reader")+"&action=CreateUser", c)
			case "duplicate":
				r = browser("POST", "/iam/user", lookupBody(token, "Reader")+"&user_name=Other", c)
			case "query":
				r = browser("POST", "/iam/user?user_name=Reader", lookupBody(token, "Reader"), c)
			case "method":
				r.Method = "DELETE"
			case "percent":
				r = browser("POST", "/iam/user", "csrf="+token+"&user_name=%GG", c)
			}
			w := serve(f.s, r)
			if w.Code == 200 || calls.Load() != 0 {
				t.Fatal("rejected input dispatched")
			}
		})
	}
}

func TestC02MaximumLookupNameIsForwardedUnchanged(t *testing.T) {
	name := strings.Repeat("A", 128)
	f, calls := userFixture(t, func(r *http.Request) (*http.Response, error) {
		data, _ := io.ReadAll(r.Body)
		if string(data) != "Action=GetUser&UserName="+name+"&Version=2010-05-08" {
			t.Error("name was changed/truncated")
		}
		return userReply(404, userErrorXML("NoSuchEntity")), nil
	})
	c, token := signIn(t, f)
	w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, name), c))
	if w.Code != 404 || calls.Load() != 1 {
		t.Fatal("128-byte lookup rejected")
	}
}

func TestC02StrictUserEnvelopeAndTraits(t *testing.T) {
	for _, body := range []string{goodUserXML, `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + goodUserXML} {
		u, err := parseUser([]byte(body), requestID, account, "reader", 200)
		if err != nil || u.Name != "Reader" {
			t.Fatal("valid user rejected")
		}
	}
	bad := []string{
		strings.Replace(goodUserXML, "</User>", "<PasswordLastUsed/></User>", 1),
		strings.Replace(goodUserXML, "</User>", "<Tags/></User>", 1),
		strings.Replace(goodUserXML, "</User>", "<UserName>Reader</UserName></User>", 1),
		strings.Replace(goodUserXML, "<User>", "<User>mixed", 1),
		strings.Replace(goodUserXML, "<UserName>Reader</UserName>", "<UserName><Nested>Reader</Nested></UserName>", 1),
		strings.Replace(goodUserXML, "<Path>/team/</Path>", "<Path> /team/</Path>", 1),
		strings.Replace(goodUserXML, "<Path>/team/</Path>", "<Path>/team/extra</Path>", 1),
		strings.Replace(goodUserXML, "AIDAINDEPENDENT01", "short", 1),
		strings.Replace(goodUserXML, "AIDAINDEPENDENT01", strings.Repeat("X", 129), 1),
		strings.Replace(goodUserXML, "AIDAINDEPENDENT01", "AIDA-invalid----", 1),
		strings.Replace(goodUserXML, "<UserName>Reader</UserName>", "<UserName>Other</UserName>", 1),
		strings.Replace(goodUserXML, "2026-10-01T01:02:03Z", "2026-10-01T01:02:03+00:00", 1),
		strings.Replace(goodUserXML, "2026-10-01T01:02:03Z", "0001-01-01T00:00:00Z", 1),
		strings.Replace(goodUserXML, "2026-10-01T01:02:03Z", "2026-99-01T01:02:03Z", 1),
		strings.Replace(goodUserXML, requestID, strings.Repeat("f", 32), 1),
		strings.Replace(goodUserXML, iamNamespace, stsNamespace, 1),
		`<!DOCTYPE x [<!ENTITY a "Reader">]>` + goodUserXML,
		goodUserXML + goodUserXML, strings.Repeat("x", (1<<20)+1),
	}
	for n, body := range bad {
		if _, err := parseUser([]byte(body), requestID, account, "Reader", 200); err == nil {
			t.Fatalf("invalid envelope/traits accepted %d", n)
		}
	}
	for _, id := range []string{strings.Repeat("_", 16), strings.Repeat("X", 128)} {
		body := strings.Replace(goodUserXML, "AIDAINDEPENDENT01", id, 1)
		if _, err := parseUser([]byte(body), requestID, account, "Reader", 200); err != nil {
			t.Fatal("model-valid ID incorrectly narrowed")
		}
	}
	if !userPath("/") || !userPath("/"+strings.Repeat("x", 510)+"/") || userPath("/"+strings.Repeat("x", 511)+"/") || userPath("/ok/ trailing") {
		t.Fatal("path boundary differs")
	}
	foreign := strings.Replace(goodUserXML, "::123456789012:", "::999999999999:", 1)
	if _, err := parseUser([]byte(foreign), requestID, account, "Reader", 200); !errors.Is(err, errIAMAccount) {
		t.Fatal("foreign account not identified")
	}
}

func TestC02ModeledErrorsAndSessionEffects(t *testing.T) {
	for _, test := range []struct {
		code             string
		upstream, status int
		revoke           bool
	}{
		{"AccessDenied", 403, 403, false}, {"NoSuchEntity", 404, 404, false}, {"UnrecognizedClientException", 403, 401, true},
		{"ExpiredTokenException", 403, 401, true}, {"RequestExpired", 400, 503, false}, {"UnknownFailure", 403, 503, false},
		{"AccessDenied", 404, 503, false},
	} {
		t.Run(test.code+http.StatusText(test.upstream), func(t *testing.T) {
			f, calls := userFixture(t, func(*http.Request) (*http.Response, error) {
				return userReply(test.upstream, userErrorXML(test.code)), nil
			})
			c, token := signIn(t, f)
			r := f.s.lookup(browser("GET", "/", "", c), true)
			last := r.last
			f.clock.Add(int64(time.Minute))
			w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c))
			if w.Code != test.status || calls.Load() != 1 || r.revoked != test.revoke || r.last != last {
				t.Fatal("modeled failure/session rule differs")
			}
			if test.revoke && (r.credentials != (Credentials{}) || r.ctx.Err() == nil || f.s.lookup(browser("GET", "/", "", c), true) != nil) {
				t.Fatal("authentication failure retained authority")
			}
			if strings.Contains(w.Body.String(), "raw-error-sentinel") || strings.Contains(w.Body.String(), "AIDAINDEPENDENT01") {
				t.Fatal("failure leaked message/stale user")
			}
		})
	}
}

func TestC02ErrorEnvelopeIsValidatedBeforeClassification(t *testing.T) {
	for _, body := range []string{
		strings.Replace(userErrorXML("AccessDenied"), "<Type>Sender</Type>", "<Type>Receiver</Type>", 1),
		strings.Replace(userErrorXML("AccessDenied"), "</Error>", "<Code>AccessDenied</Code></Error>", 1),
		strings.Replace(userErrorXML("AccessDenied"), requestID, "bad", 1),
		strings.Replace(userErrorXML("AccessDenied"), "raw-error-sentinel &lt;script&gt;", strings.Repeat("x", 1025), 1),
		strings.Replace(userErrorXML("AccessDenied"), "</ErrorResponse>", "<Unknown/></ErrorResponse>", 1),
		strings.Replace(userErrorXML("AccessDenied"), iamNamespace, stsNamespace, 1),
	} {
		if _, err := parseUser([]byte(body), requestID, account, "Reader", 403); !errors.Is(err, errIAMUnavailable) {
			t.Fatal("invalid error classified as denial")
		}
	}
}

func TestC02HeldResponseCannotSurviveLogoutExpiryOrClose(t *testing.T) {
	for _, kind := range []string{"logout", "expiry", "close"} {
		t.Run(kind, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			f, calls := userFixture(t, func(*http.Request) (*http.Response, error) {
				close(started)
				<-release
				return userReply(200, goodUserXML), nil
			})
			c, token := signIn(t, f)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c)) }()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("lookup did not start")
			}
			w := serve(f.s, browser("GET", "/", "", c))
			if w.Code != 503 || f.calls.Load() != 1 {
				t.Fatal("STS escaped shared busy admission")
			}
			switch kind {
			case "logout":
				if w := serve(f.s, browser("POST", "/logout", url.Values{"csrf": {token}}.Encode(), c)); w.Code != 303 {
					t.Fatal("logout failed")
				}
			case "expiry":
				f.clock.Add(int64(absoluteLimit))
			case "close":
				f.s.Close()
			}
			once.Do(func() { close(release) })
			select {
			case w := <-done:
				if w.Code != 401 || strings.Contains(w.Body.String(), "AIDAINDEPENDENT01") || calls.Load() != 1 {
					t.Fatal("late response admitted")
				}
			case <-time.After(time.Second):
				t.Fatal("owned request did not finish")
			}
		})
	}
}

func TestC02FailureReplacesPriorResultAndPreservesSession(t *testing.T) {
	var phase atomic.Int32
	f, _ := userFixture(t, func(*http.Request) (*http.Response, error) {
		if phase.Add(1) == 1 {
			return userReply(200, goodUserXML), nil
		}
		return userReply(200, "malformed"), nil
	})
	c, token := signIn(t, f)
	if w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c)); w.Code != 200 {
		t.Fatal("first lookup failed")
	}
	w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c))
	if w.Code != 503 || strings.Contains(w.Body.String(), "AIDAINDEPENDENT01") || f.s.lookup(browser("GET", "/", "", c), true) == nil {
		t.Fatal("stale fallback or incorrect invalidation")
	}
}

func TestC02EscapedPathAndARNRemainText(t *testing.T) {
	body := strings.ReplaceAll(goodUserXML, "/team/", "/&lt;script&gt;/")
	f, _ := userFixture(t, func(*http.Request) (*http.Response, error) { return userReply(200, body), nil })
	c, token := signIn(t, f)
	w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c))
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>") || !strings.Contains(w.Body.String(), "/&lt;script&gt;/") {
		t.Fatal("API text not escaped")
	}
}

func TestC02TransportBoundsAndNoRedirectRetry(t *testing.T) {
	for _, kind := range []string{"redirect", "body-limit", "error-limit", "encoding", "duplicate-header", "transport"} {
		t.Run(kind, func(t *testing.T) {
			f, calls := userFixture(t, func(*http.Request) (*http.Response, error) {
				r := userReply(200, goodUserXML)
				switch kind {
				case "redirect":
					r.StatusCode = 307
					r.Header.Set("Location", "https://foreign.example.test/")
				case "body-limit":
					r.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", (1<<20)+1)))
				case "error-limit":
					r.StatusCode = 403
					r.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", (64<<10)+1)))
				case "encoding":
					r.Header.Set("Content-Encoding", "gzip")
				case "duplicate-header":
					r.Header.Add("X-Amzn-Requestid", requestID)
				case "transport":
					return nil, errors.New("raw-error-sentinel")
				}
				return r, nil
			})
			c, token := signIn(t, f)
			w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c))
			if w.Code != 503 || calls.Load() != 1 || strings.Contains(w.Body.String(), "raw-error-sentinel") {
				t.Fatal("transport fallback/retry/leak")
			}
		})
	}
}

func TestC02OptionalTargetAndGlobalCapacity(t *testing.T) {
	f := newFixture(t, nil)
	c, _ := signIn(t, f)
	if w := serve(f.s, browser("GET", "/iam/user", "", c)); w.Code != 404 {
		t.Fatal("unconfigured IAM exposed")
	}
	f, calls := userFixture(t, nil)
	c, token := signIn(t, f)
	for n := 0; n < cap(f.s.outbound); n++ {
		f.s.outbound <- struct{}{}
	}
	w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c))
	for n := 0; n < cap(f.s.outbound); n++ {
		<-f.s.outbound
	}
	if w.Code != 503 || calls.Load() != 0 {
		t.Fatal("capacity rejection queued work")
	}
	for _, origin := range []string{"http://iam.example.test", "https://iam.example.test/path", "https://iam.example.test?x", "https://user@iam.example.test", " https://iam.example.test"} {
		if _, err := newIAMClient(origin, account, x509.NewCertPool()); err == nil {
			t.Fatal("invalid IAM origin accepted")
		}
	}
	configured, err := New(Config{Origin: "https://console.example.test", STSOrigin: "https://sts.example.test", IAMOrigin: "https://iam.example.test", Account: account, Environment: "Development", Roots: x509.NewCertPool()})
	if err != nil || configured.iam == nil {
		t.Fatal("explicit IAM target not constructed")
	}
	configured.Close()
}

func FuzzUserEnvelope(f *testing.F) {
	f.Add([]byte(goodUserXML), true)
	f.Add([]byte(userErrorXML("AccessDenied")), false)
	f.Fuzz(func(t *testing.T, body []byte, success bool) {
		status := 403
		if success {
			status = 200
		}
		u, err := parseUser(body, requestID, account, "Reader", status)
		if err == nil && (!returnedUserNamePattern.MatchString(u.Name) || u.ARN != "arn:aws:iam::"+account+":user"+u.Path+u.Name || !iamUserIDPattern.MatchString(u.ID)) {
			t.Fatal("invalid successful projection")
		}
	})
}
