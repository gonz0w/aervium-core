// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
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

const goodRoleXML = `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult><Role><Path>/team/</Path><RoleName>Reader</RoleName><RoleId>INDEPENDENT_ROLE1</RoleId><Arn>arn:aws:iam::123456789012:role/team/Reader</Arn><CreateDate>2026-10-01T01:02:03Z</CreateDate><AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22AWS%22%3A%22arn%3Aaws%3Aiam%3A%3A123456789012%3Auser%2Fpolicy-sentinel%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D</AssumeRolePolicyDocument><MaxSessionDuration>3600</MaxSessionDuration></Role></GetRoleResult><ResponseMetadata><RequestId>0123456789abcdef0123456789abcdef</RequestId></ResponseMetadata></GetRoleResponse>`

func roleFixture(t *testing.T, handler heldTransport) (*fixture, *atomic.Int32) {
	t.Helper()
	f := newFixture(t, nil)
	api, err := newIAMClient("https://iam.example.test", account, f.s.api.client.Transport.(*http.Transport).TLSClientConfig.RootCAs)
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
		return userReply(200, goodRoleXML), nil
	})
	f.s.iam = api
	return f, calls
}

func roleLookupBody(csrf, name string) string {
	return url.Values{"csrf": {csrf}, "role_name": {name}}.Encode()
}

func TestC03LiteralIAMRequestAndIndependentSignature(t *testing.T) {
	data, err := os.ReadFile("testdata/iam-role-signing-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Body          string `json:"body"`
		BodyHash      string `json:"body_sha256"`
		CanonicalHash string `json:"canonical_sha256"`
		Signature     string `json:"signature"`
	}
	if json.Unmarshal(data, &vector) != nil || len(vector.Signature) != 64 || vector.CanonicalHash != "ea6855c1eac715a3f1e99991487eedf73c372a4866bdb5fd5fbe679f1bf16c4e" {
		t.Fatal("independent vector unavailable")
	}
	f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		literal := "Action=GetRole&RoleName=Lookup%2BRole%3D%40.test&Version=2010-05-08"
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
		return userReply(200, strings.ReplaceAll(goodRoleXML, "Reader", "Lookup+Role=@.test")), nil
	})
	c, token := signIn(t, f)
	w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Lookup+Role=@.test"), c))
	if w.Code != 200 || calls.Load() != 1 || f.calls.Load() != 1 || !strings.Contains(html.UnescapeString(w.Body.String()), "Lookup+Role=@.test") {
		t.Fatalf("one-call metadata lookup failed: %d/%d/%d", w.Code, calls.Load(), f.calls.Load())
	}
}

func TestC03RoleFormAndSuccessProjection(t *testing.T) {
	f, calls := roleFixture(t, nil)
	c, token := signIn(t, f)
	record := f.s.lookup(browser("GET", "/", "", c), true)
	last := record.last
	f.clock.Add(int64(time.Minute))
	w := serve(f.s, browser("GET", "/iam/role", "", c))
	if w.Code != 200 || calls.Load() != 0 || f.calls.Load() != 1 || record.last != last || !strings.Contains(w.Body.String(), `for="role-name"`) {
		t.Fatal("GET performed work or renewed activity")
	}
	w = serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "reader"), c))
	if w.Code != 200 || calls.Load() != 1 || !strings.Contains(w.Body.String(), "INDEPENDENT_ROLE1") || !strings.Contains(w.Body.String(), "Read at") ||
		!strings.Contains(w.Body.String(), "Reader</h2>") || !record.last.After(last) {
		t.Fatal("fresh typed role projection missing")
	}
	for _, forbidden := range []string{synthetic.AccessKey, synthetic.Secret, synthetic.Token, "<script", "raw-error-sentinel", "GetRoleResponse"} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Fatal("forbidden response content")
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'none'") {
		t.Fatal("sensitive page headers changed")
	}
}

func TestC03InvalidAdmissionMakesNoIAMCall(t *testing.T) {
	for _, name := range []string{"", " Reader", "Reader ", "bad/name", "reader%2B", "用户", strings.Repeat("a", 65)} {
		t.Run(name, func(t *testing.T) {
			f, calls := roleFixture(t, nil)
			c, token := signIn(t, f)
			if w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, name), c)); w.Code != 400 || calls.Load() != 0 {
				t.Fatal("invalid name dispatched")
			}
		})
	}
	for _, kind := range []string{"csrf", "origin", "session", "extra", "duplicate", "query", "method", "percent"} {
		t.Run(kind, func(t *testing.T) {
			f, calls := roleFixture(t, nil)
			c, token := signIn(t, f)
			r := browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c)
			switch kind {
			case "csrf":
				r = browser("POST", "/iam/role", roleLookupBody("wrong", "Reader"), c)
			case "origin":
				r.Header.Set("Origin", "https://foreign.example.test")
			case "session":
				r.Header.Del("Cookie")
			case "extra":
				r = browser("POST", "/iam/role", roleLookupBody(token, "Reader")+"&action=CreateUser", c)
			case "duplicate":
				r = browser("POST", "/iam/role", roleLookupBody(token, "Reader")+"&role_name=Other", c)
			case "query":
				r = browser("POST", "/iam/role?role_name=Reader", roleLookupBody(token, "Reader"), c)
			case "method":
				r.Method = "DELETE"
			case "percent":
				r = browser("POST", "/iam/role", "csrf="+token+"&role_name=%GG", c)
			}
			w := serve(f.s, r)
			if w.Code == 200 || calls.Load() != 0 {
				t.Fatal("rejected input dispatched")
			}
		})
	}
}

func TestC03MaximumLookupNameIsForwardedUnchanged(t *testing.T) {
	name := strings.Repeat("A", 64)
	f, calls := roleFixture(t, func(r *http.Request) (*http.Response, error) {
		data, _ := io.ReadAll(r.Body)
		if string(data) != "Action=GetRole&RoleName="+name+"&Version=2010-05-08" {
			t.Error("name was changed/truncated")
		}
		return userReply(404, userErrorXML("NoSuchEntity")), nil
	})
	c, token := signIn(t, f)
	w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, name), c))
	if w.Code != 404 || calls.Load() != 1 {
		t.Fatal("64-byte lookup rejected")
	}
}

func TestC03StrictRoleEnvelopeAndTraits(t *testing.T) {
	for _, body := range []string{goodRoleXML, `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + goodRoleXML} {
		u, err := parseRole([]byte(body), requestID, account, "reader", 200)
		if err != nil || u.Name != "Reader" {
			t.Fatal("valid role rejected")
		}
	}
	bad := []string{
		strings.Replace(goodRoleXML, "</Role>", "<PasswordLastUsed/></Role>", 1),
		strings.Replace(goodRoleXML, "</Role>", "<Tags/></Role>", 1),
		strings.Replace(goodRoleXML, "</Role>", "<RoleName>Reader</RoleName></Role>", 1),
		strings.Replace(goodRoleXML, "<Role>", "<Role>mixed", 1),
		strings.Replace(goodRoleXML, "<RoleName>Reader</RoleName>", "<RoleName><Nested>Reader</Nested></RoleName>", 1),
		strings.Replace(goodRoleXML, "<Path>/team/</Path>", "<Path> /team/</Path>", 1),
		strings.Replace(goodRoleXML, "<Path>/team/</Path>", "<Path>/team/extra</Path>", 1),
		strings.Replace(goodRoleXML, "INDEPENDENT_ROLE1", "short", 1),
		strings.Replace(goodRoleXML, "INDEPENDENT_ROLE1", strings.Repeat("X", 129), 1),
		strings.Replace(goodRoleXML, "INDEPENDENT_ROLE1", "AIDA-invalid----", 1),
		strings.Replace(goodRoleXML, "<RoleName>Reader</RoleName>", "<RoleName>Other</RoleName>", 1),
		strings.Replace(goodRoleXML, "2026-10-01T01:02:03Z", "2026-10-01T01:02:03+00:00", 1),
		strings.Replace(goodRoleXML, "2026-10-01T01:02:03Z", "0001-01-01T00:00:00Z", 1),
		strings.Replace(goodRoleXML, "2026-10-01T01:02:03Z", "2026-99-01T01:02:03Z", 1),
		strings.Replace(goodRoleXML, requestID, strings.Repeat("f", 32), 1),
		strings.Replace(goodRoleXML, iamNamespace, stsNamespace, 1),
		`<!DOCTYPE x [<!ENTITY a "Reader">]>` + goodRoleXML,
		goodRoleXML + goodRoleXML, strings.Repeat("x", (1<<20)+1),
	}
	for n, body := range bad {
		if _, err := parseRole([]byte(body), requestID, account, "Reader", 200); err == nil {
			t.Fatalf("invalid envelope/traits accepted %d", n)
		}
	}
	for _, id := range []string{strings.Repeat("_", 16), strings.Repeat("X", 128)} {
		body := strings.Replace(goodRoleXML, "INDEPENDENT_ROLE1", id, 1)
		if _, err := parseRole([]byte(body), requestID, account, "Reader", 200); err != nil {
			t.Fatal("model-valid ID incorrectly narrowed")
		}
	}
	if !userPath("/") || !userPath("/"+strings.Repeat("x", 510)+"/") || userPath("/"+strings.Repeat("x", 511)+"/") || userPath("/ok/ trailing") {
		t.Fatal("path boundary differs")
	}
	foreign := strings.Replace(goodRoleXML, "::123456789012:", "::999999999999:", 1)
	if _, err := parseRole([]byte(foreign), requestID, account, "Reader", 200); !errors.Is(err, errIAMAccount) {
		t.Fatal("foreign account not identified")
	}
}

func TestC03ModeledErrorsAndSessionEffects(t *testing.T) {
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
			f, calls := roleFixture(t, func(*http.Request) (*http.Response, error) {
				return userReply(test.upstream, userErrorXML(test.code)), nil
			})
			c, token := signIn(t, f)
			r := f.s.lookup(browser("GET", "/", "", c), true)
			last := r.last
			f.clock.Add(int64(time.Minute))
			w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
			if w.Code != test.status || calls.Load() != 1 || r.revoked != test.revoke || r.last != last {
				t.Fatal("modeled failure/session rule differs")
			}
			if test.revoke && (r.credentials != (Credentials{}) || r.ctx.Err() == nil || f.s.lookup(browser("GET", "/", "", c), true) != nil) {
				t.Fatal("authentication failure retained authority")
			}
			if strings.Contains(w.Body.String(), "raw-error-sentinel") || strings.Contains(w.Body.String(), "INDEPENDENT_ROLE1") {
				t.Fatal("failure leaked message/stale role")
			}
		})
	}
}

func TestC03ErrorEnvelopeIsValidatedBeforeClassification(t *testing.T) {
	for _, body := range []string{
		strings.Replace(userErrorXML("AccessDenied"), "<Type>Sender</Type>", "<Type>Receiver</Type>", 1),
		strings.Replace(userErrorXML("AccessDenied"), "</Error>", "<Code>AccessDenied</Code></Error>", 1),
		strings.Replace(userErrorXML("AccessDenied"), requestID, "bad", 1),
		strings.Replace(userErrorXML("AccessDenied"), "raw-error-sentinel &lt;script&gt;", strings.Repeat("x", 1025), 1),
		strings.Replace(userErrorXML("AccessDenied"), "</ErrorResponse>", "<Unknown/></ErrorResponse>", 1),
		strings.Replace(userErrorXML("AccessDenied"), iamNamespace, stsNamespace, 1),
	} {
		if _, err := parseRole([]byte(body), requestID, account, "Reader", 403); !errors.Is(err, errIAMUnavailable) {
			t.Fatal("invalid error classified as denial")
		}
	}
}

func TestC03HeldResponseCannotSurviveLogoutExpiryOrClose(t *testing.T) {
	for _, kind := range []string{"logout", "expiry", "close"} {
		t.Run(kind, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			f, calls := roleFixture(t, func(*http.Request) (*http.Response, error) {
				close(started)
				<-release
				return userReply(200, goodRoleXML), nil
			})
			c, token := signIn(t, f)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c)) }()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("lookup did not start")
			}
			w := serve(f.s, browser("GET", "/", "", c))
			if w.Code != 503 || f.calls.Load() != 1 {
				t.Fatal("STS escaped shared busy admission")
			}
			if w := serve(f.s, browser("POST", "/iam/user", lookupBody(token, "Reader"), c)); w.Code != 503 || calls.Load() != 1 {
				t.Fatal("GetUser escaped shared busy admission")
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
				if w.Code != 401 || strings.Contains(w.Body.String(), "INDEPENDENT_ROLE1") || calls.Load() != 1 {
					t.Fatal("late response admitted")
				}
			case <-time.After(time.Second):
				t.Fatal("owned request did not finish")
			}
		})
	}
}

func TestC03FailureReplacesPriorResultAndPreservesSession(t *testing.T) {
	var phase atomic.Int32
	f, _ := roleFixture(t, func(*http.Request) (*http.Response, error) {
		if phase.Add(1) == 1 {
			return userReply(200, goodRoleXML), nil
		}
		return userReply(200, "malformed"), nil
	})
	c, token := signIn(t, f)
	if w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c)); w.Code != 200 {
		t.Fatal("first lookup failed")
	}
	w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
	if w.Code != 503 || strings.Contains(w.Body.String(), "INDEPENDENT_ROLE1") || f.s.lookup(browser("GET", "/", "", c), true) == nil {
		t.Fatal("stale fallback or incorrect invalidation")
	}
}

func TestC03EscapedPathAndARNRemainText(t *testing.T) {
	body := strings.ReplaceAll(goodRoleXML, "/team/", "/&lt;script&gt;/")
	f, _ := roleFixture(t, func(*http.Request) (*http.Response, error) { return userReply(200, body), nil })
	c, token := signIn(t, f)
	w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>") || !strings.Contains(w.Body.String(), "/&lt;script&gt;/") {
		t.Fatal("API text not escaped")
	}
}

func TestC03TransportBoundsAndNoRedirectRetry(t *testing.T) {
	for _, kind := range []string{"redirect", "body-limit", "error-limit", "encoding", "duplicate-header", "transport"} {
		t.Run(kind, func(t *testing.T) {
			f, calls := roleFixture(t, func(*http.Request) (*http.Response, error) {
				r := userReply(200, goodRoleXML)
				switch kind {
				case "redirect":
					r.StatusCode = http.StatusTemporaryRedirect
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
			w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
			if w.Code != 503 || calls.Load() != 1 || strings.Contains(w.Body.String(), "raw-error-sentinel") {
				t.Fatal("transport fallback/retry/leak")
			}
		})
	}
}

func TestC03OptionalTargetAndGlobalCapacity(t *testing.T) {
	f := newFixture(t, nil)
	c, _ := signIn(t, f)
	if w := serve(f.s, browser("GET", "/iam/role", "", c)); w.Code != 404 {
		t.Fatal("unconfigured IAM exposed")
	}
	f, calls := roleFixture(t, nil)
	c, token := signIn(t, f)
	for n := 0; n < cap(f.s.outbound); n++ {
		f.s.outbound <- struct{}{}
	}
	w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
	for n := 0; n < cap(f.s.outbound); n++ {
		<-f.s.outbound
	}
	if w.Code != 503 || calls.Load() != 0 {
		t.Fatal("capacity rejection queued work")
	}

}

func FuzzRoleEnvelope(f *testing.F) {
	f.Add([]byte(goodRoleXML), true)
	f.Add([]byte(userErrorXML("AccessDenied")), false)
	f.Fuzz(func(t *testing.T, body []byte, success bool) {
		status := 403
		if success {
			status = 200
		}
		u, err := parseRole(body, requestID, account, "Reader", status)
		if err == nil && (!returnedUserNamePattern.MatchString(u.Name) || u.ARN != "arn:aws:iam::"+account+":role"+u.Path+u.Name || !iamUserIDPattern.MatchString(u.ID)) {
			t.Fatal("invalid successful projection")
		}
	})
}

func replaceRoleField(body, name, value string) string {
	start := strings.Index(body, "<"+name+">") + len(name) + 2
	end := strings.Index(body[start:], "</"+name+">") + start
	return body[:start] + value + body[end:]
}

func encodedDocument(source string) string {
	return strings.ReplaceAll(url.QueryEscape(source), "+", "%20")
}

func TestC03EveryRequiredRoleLeafAndExtension(t *testing.T) {
	for _, field := range []string{"Path", "RoleName", "RoleId", "Arn", "CreateDate", "AssumeRolePolicyDocument", "MaxSessionDuration"} {
		start := strings.Index(goodRoleXML, "<"+field+">")
		end := strings.Index(goodRoleXML, "</"+field+">") + len(field) + 3
		leaf := goodRoleXML[start:end]
		for _, test := range []struct{ kind, body string }{
			{"missing", goodRoleXML[:start] + goodRoleXML[end:]},
			{"duplicate", goodRoleXML[:end] + leaf + goodRoleXML[end:]},
			{"empty", replaceRoleField(goodRoleXML, field, "")},
			{"nested", replaceRoleField(goodRoleXML, field, "<Nested>value</Nested>")},
		} {
			t.Run(field+test.kind, func(t *testing.T) {
				if _, err := parseRole([]byte(test.body), requestID, account, "Reader", 200); err == nil {
					t.Fatal("incomplete or ambiguous role accepted")
				}
			})
		}
	}
	for _, field := range []string{"PermissionsBoundary", "RoleLastUsed", "Unknown"} {
		if _, err := parseRole([]byte(strings.Replace(goodRoleXML, "</Role>", "<"+field+"/></Role>", 1)), requestID, account, "Reader", 200); err == nil {
			t.Fatal("unsupported extension accepted")
		}
	}
}

func TestC03MetadataBoundsAndForeignSession(t *testing.T) {
	for _, duration := range []string{"3600", "43200"} {
		r, err := parseRole([]byte(replaceRoleField(goodRoleXML, "MaxSessionDuration", duration)), requestID, account, "Reader", 200)
		if err != nil || fmt.Sprint(r.MaxSessionDuration) != duration {
			t.Fatal("duration boundary rejected")
		}
	}
	for _, duration := range []string{"3599", "43201", "03600", "+3600", "3600.0", "99999999999999999999999"} {
		if _, err := parseRole([]byte(replaceRoleField(goodRoleXML, "MaxSessionDuration", duration)), requestID, account, "Reader", 200); err == nil {
			t.Fatal("noncanonical duration accepted")
		}
	}
	for _, name := range []string{"A", strings.Repeat("A", 64)} {
		body := strings.ReplaceAll(goodRoleXML, "Reader", name)
		if _, err := parseRole([]byte(body), requestID, account, strings.ToLower(name), 200); err != nil {
			t.Fatal("valid role-name boundary rejected")
		}
	}
	for _, path := range []string{"/", "/" + strings.Repeat("x", 510) + "/"} {
		body := strings.ReplaceAll(goodRoleXML, "/team/", path)
		if _, err := parseRole([]byte(body), requestID, account, "Reader", 200); err != nil {
			t.Fatal("valid role path rejected")
		}
	}
	f, calls := roleFixture(t, func(*http.Request) (*http.Response, error) {
		return userReply(200, strings.Replace(goodRoleXML, "::123456789012:role", "::999999999999:role", 1)), nil
	})
	c, token := signIn(t, f)
	r := f.s.lookup(browser("GET", "/", "", c), true)
	w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
	if w.Code != 401 || calls.Load() != 1 || !r.revoked || r.credentials != (Credentials{}) || strings.Contains(w.Body.String(), "INDEPENDENT_ROLE1") {
		t.Fatal("foreign account retained local authority")
	}
}

func roleDescription(value string) string {
	var escaped strings.Builder
	_ = xml.EscapeText(&escaped, []byte(value))
	return strings.Replace(goodRoleXML, "</Role>", "<Description>"+escaped.String()+"</Description></Role>", 1)
}

func TestC03OptionalDescriptionPreservesTextAndEscaping(t *testing.T) {
	absent, err := parseRole([]byte(goodRoleXML), requestID, account, "Reader", 200)
	if err != nil || absent.Description != nil {
		t.Fatal("absent description fabricated")
	}
	for _, value := range []string{"", " \t\n\r\u00a0 ", strings.Repeat("é", 1000), " <script> & ' \" </script> "} {
		t.Run(fmt.Sprint(len(value)), func(t *testing.T) {
			body := roleDescription(value)
			r, err := parseRole([]byte(body), requestID, account, "Reader", 200)
			if err != nil || r.Description == nil || *r.Description != value {
				t.Fatal("description text/presence changed")
			}
			f, _ := roleFixture(t, func(*http.Request) (*http.Response, error) { return userReply(200, body), nil })
			c, token := signIn(t, f)
			w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
			if w.Code != 200 || !strings.Contains(w.Body.String(), `<dt>Description</dt><dd class="description">`) || strings.Contains(w.Body.String(), "<script>") || !strings.Contains(html.UnescapeString(w.Body.String()), value) {
				t.Fatal("description presence or HTML escaping differs")
			}
		})
	}
	for _, value := range []string{strings.Repeat("é", 1001), "snowman☃", "\x01"} {
		if _, err := parseRole([]byte(roleDescription(value)), requestID, account, "Reader", 200); err == nil {
			t.Fatal("out-of-scope description accepted")
		}
	}
	for _, body := range []string{
		strings.Replace(goodRoleXML, "</Role>", "<Description/><Description/></Role>", 1),
		strings.Replace(goodRoleXML, "</Role>", "<Description><Nested/></Description></Role>", 1),
	} {
		if _, err := parseRole([]byte(body), requestID, account, "Reader", 200); err == nil {
			t.Fatal("ambiguous description accepted")
		}
	}
}

func TestC03OpaqueDocumentSyntaxLimitsAndDiscard(t *testing.T) {
	array := func(n int) string { return `{"x":[` + strings.Repeat("0,", n-1) + "0]}" }
	depth := func(n int) string { return `{"x":` + strings.Repeat("[", n) + "0" + strings.Repeat("]", n) + "}" }
	for _, test := range []struct {
		name, wire string
		valid      bool
	}{
		{"whitespace-heavy", encodedDocument(strings.Repeat(" ", 3000) + `{"x":"policy-sentinel"}`), true},
		{"source-max", encodedDocument(strings.Repeat(" ", 131070) + "{}"), true},
		{"source-over", encodedDocument(strings.Repeat(" ", 131071) + "{}"), false},
		{"unicode-escape-percent-plus", encodedDocument(`{"x":"\u2603%zz+"}`), true},
		{"raw-latin1", encodedDocument(`{"x":"é"}`), true},
		{"raw-unicode", encodedDocument(`{"x":"☃"}`), false},
		{"depth-max", encodedDocument(depth(15)), true},
		{"depth-over", encodedDocument(depth(16)), false},
		{"tokens-max", encodedDocument(array(9995)), true},
		{"tokens-over", encodedDocument(array(9996)), false},
		{"duplicate-decoded-key", encodedDocument(`{"x":1,"\u0078":2}`), false},
		{"nested-duplicate", encodedDocument(`{"x":{"y":1,"y":2}}`), false},
		{"trailing-document", encodedDocument("{}{}"), false},
		{"nonobject", encodedDocument("[]"), false},
		{"bad-json", encodedDocument(`{"x":}`), false},
		{"invalid-utf8", "%7B%22x%22%3A%22%FF%22%7D", false},
		{"invalid-percent", "%7B%GG%7D", false},
		{"short-percent", "%7B%7", false},
		{"bare-plus", "%7B%22x%22%3A%22+%22%7D", false},
		{"bare-brace", "{}", false},
		{"encoded-over", strings.Repeat("a", 786433), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := replaceRoleField(goodRoleXML, "AssumeRolePolicyDocument", test.wire)
			_, err := parseRole([]byte(body), requestID, account, "Reader", 200)
			if (err == nil) != test.valid {
				t.Fatal("opaque document syntax/limit rule differs")
			}
		})
	}
	f, _ := roleFixture(t, nil)
	c, token := signIn(t, f)
	w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
	for _, forbidden := range []string{"policy-sentinel", "AssumeRolePolicyDocument", "%7B%22Version", synthetic.AccessKey, synthetic.Secret, synthetic.Token} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Fatal("opaque/credential data exposed")
		}
	}
}

func TestC03FreshRoleReplacement(t *testing.T) {
	var phase atomic.Int32
	f, calls := roleFixture(t, func(*http.Request) (*http.Response, error) {
		switch phase.Add(1) {
		case 1:
			return userReply(200, goodRoleXML), nil
		case 2:
			return userReply(200, strings.Replace(goodRoleXML, "INDEPENDENT_ROLE1", "INDEPENDENT_ROLE2", 1)), nil
		case 3:
			return userReply(403, userErrorXML("AccessDenied")), nil
		default:
			return userReply(404, userErrorXML("NoSuchEntity")), nil
		}
	})
	c, token := signIn(t, f)
	for _, want := range []struct {
		status int
		id     string
	}{{200, "INDEPENDENT_ROLE1"}, {200, "INDEPENDENT_ROLE2"}, {403, ""}, {404, ""}} {
		w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
		if w.Code != want.status || want.id != "" && !strings.Contains(w.Body.String(), want.id) || want.id == "" && strings.Contains(w.Body.String(), "INDEPENDENT_ROLE") {
			t.Fatal("fresh role/authorization response replaced by stale state")
		}
	}
	if calls.Load() != 4 || f.calls.Load() != 1 {
		t.Fatal("unexpected refresh/prefetch")
	}
}

func TestC03RoleCannotOverlapHeldIdentityOrUserRead(t *testing.T) {
	for _, operation := range []string{"identity", "user"} {
		t.Run(operation, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			f, calls := roleFixture(t, func(*http.Request) (*http.Response, error) {
				close(started)
				<-release
				return userReply(200, goodUserXML), nil
			})
			c, token := signIn(t, f)
			first := browser("POST", "/iam/user", lookupBody(token, "Reader"), c)
			if operation == "identity" {
				f.s.api.client.Transport = heldTransport(func(*http.Request) (*http.Response, error) {
					close(started)
					<-release
					return userReply(200, goodXML), nil
				})
				first = browser("GET", "/", "", c)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- serve(f.s, first) }()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("first read did not start")
			}
			before := calls.Load()
			w := serve(f.s, browser("POST", "/iam/role", roleLookupBody(token, "Reader"), c))
			if w.Code != 503 || calls.Load() != before || strings.Contains(w.Body.String(), "INDEPENDENT_ROLE1") {
				t.Fatal("role lookup escaped shared session admission")
			}
			once.Do(func() { close(release) })
			select {
			case w := <-done:
				if w.Code != 200 {
					t.Fatal("held first read failed")
				}
			case <-time.After(time.Second):
				t.Fatal("held first read did not finish")
			}
		})
	}
}
