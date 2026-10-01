// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

type vector struct {
	Name, Service, Method, URL, Body, Token string
	Headers                                 http.Header
}

type fixture struct {
	Date, Secret string
	KeyID        string `json:"key_id"`
	Vectors      []vector
}

func load(t testing.TB) fixture {
	t.Helper()
	data, err := os.ReadFile("../sigv4/testdata/sdk-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func request(t testing.TB, item vector) *http.Request {
	t.Helper()
	r, err := http.NewRequest(item.Method, item.URL, strings.NewReader(item.Body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header = item.Headers.Clone()
	return r
}

func setup(t testing.TB, item vector, writer io.Writer) (*Handler, sigv4.Principal) {
	t.Helper()
	f := load(t)
	when, err := time.Parse(time.RFC3339, f.Date)
	if err != nil {
		t.Fatal(err)
	}
	principal := sigv4.Principal{Account: "000000000001", UserID: "fixture-user-id", ARN: "arn:aws:iam::000000000001:user/fixture"}
	credential := sigv4.Credential{Principal: principal, Secret: f.Secret, Active: true}
	if item.Token != "" {
		credential.Temporary, credential.TokenHash, credential.Expires = true, sha256.Sum256([]byte(item.Token)), when.Add(time.Hour)
		credential.Principal.UserID = "fixture-role-id:session"
		credential.Principal.ARN = "arn:aws:sts::000000000001:assumed-role/fixture/session"
	}
	h, err := New(Config{Audit: writer, Verifier: sigv4.Verifier{Service: item.Service, Region: "us-east-1", Host: request(t, item).Host,
		Account: principal.Account, Clock: func() time.Time { return when },
		Lookup: func(_ context.Context, key string) (sigv4.Credential, bool) { return credential, key == f.KeyID }}})
	if err != nil {
		t.Fatal(err)
	}
	return h, credential.Principal
}

// M1-QUERY-001, STS-IDENTITY-001: decode independently signed wire responses.
func TestGetCallerIdentityWireResponse(t *testing.T) {
	for _, index := range []int{0, 1, 2, 4} {
		item := load(t).Vectors[index]
		t.Run(item.Name, func(t *testing.T) {
			var audit bytes.Buffer
			h, expected := setup(t, item, &audit)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(t, item))
			if w.Code != 200 {
				t.Fatalf("identity request failed: status %d", w.Code)
			}
			var response struct {
				XMLName xml.Name
				UserID  string `xml:"GetCallerIdentityResult>UserId"`
				Account string `xml:"GetCallerIdentityResult>Account"`
				ARN     string `xml:"GetCallerIdentityResult>Arn"`
				ID      string `xml:"ResponseMetadata>RequestId"`
			}
			if err := xml.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if response.XMLName.Local != "GetCallerIdentityResponse" || response.XMLName.Space != "https://sts.amazonaws.com/doc/2011-06-15/" || response.UserID != expected.UserID || response.Account != expected.Account || response.ARN != expected.ARN || len(response.ID) != 32 {
				t.Fatal("incorrect modeled identity response")
			}
			if w.Header().Get("X-Amzn-Requestid") != response.ID || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing request correlation/cache protection")
			}
			var event auditEvent
			if err := json.Unmarshal(audit.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if event.RequestID != response.ID || event.PrincipalID != expected.UserID || event.Action != "GetCallerIdentity" || event.Result != "success" {
				t.Fatal("audit correlation failed")
			}
			if strings.Contains(audit.String(), load(t).Secret) || (item.Token != "" && strings.Contains(audit.String(), item.Token)) {
				t.Fatal("secret appeared in audit")
			}
		})
	}
}

// M1-QUERY-002, M1-ERROR-001: unsigned, malformed and unsupported requests.
func TestRejectedWireRequests(t *testing.T) {
	f := load(t)
	cases := []struct {
		name   string
		index  int
		edit   func(*http.Request)
		status int
		code   string
	}{
		{"unsigned", 0, func(r *http.Request) { r.Header.Del("Authorization") }, 403, "MissingAuthenticationToken"},
		{"body-tamper", 0, func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("Action=GetCallerIdentity&Version=2011-06-14"))
		}, 403, "SignatureDoesNotMatch"},
		{"unknown-query-fields", 3, func(*http.Request) {}, 400, "ValidationError"},
		{"iam-action", 5, func(*http.Request) {}, 400, "InvalidAction"},
		{"path", 0, func(r *http.Request) { r.URL.Path = "/other" }, 400, "InvalidParameterValue"},
		{"method", 0, func(r *http.Request) { r.Method = "PUT" }, 400, "InvalidParameterValue"},
		{"host", 0, func(r *http.Request) { r.Host = "other.bsdcloud.test" }, 403, "SignatureDoesNotMatch"},
		{"oversized-known-body", 0, func(r *http.Request) { r.ContentLength = MaxBodyBytes + 1 }, 413, "InvalidParameterValue"},
		{"oversized-stream", 0, func(r *http.Request) {
			r.ContentLength = -1
			r.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", MaxBodyBytes+1)))
		}, 400, "InvalidParameterValue"},
		{"oversized-header", 0, func(r *http.Request) { r.Header.Set("X-Extra", strings.Repeat("x", MaxHeaderBytes)) }, 413, "InvalidParameterValue"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var audit bytes.Buffer
			h, _ := setup(t, f.Vectors[tc.index], &audit)
			r := request(t, f.Vectors[tc.index])
			tc.edit(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var response struct {
				XMLName xml.Name
				Code    string `xml:"Error>Code"`
				Type    string `xml:"Error>Type"`
				ID      string `xml:"RequestId"`
			}
			if err := xml.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.status || response.Code != tc.code || response.Type != "Sender" || response.ID != w.Header().Get("X-Amzn-Requestid") || len(response.ID) != 32 {
				t.Fatalf("unexpected public rejection: status %d code %s", w.Code, response.Code)
			}
			if strings.Contains(w.Body.String(), f.Secret) || strings.Contains(audit.String(), f.Secret) || strings.Contains(audit.String(), r.Header.Get("Authorization")) && r.Header.Get("Authorization") != "" {
				t.Fatal("authentication material disclosed")
			}
		})
	}
}

func TestStrictQueryDecoding(t *testing.T) {
	cases := []struct{ name, method, query, body, contentType, code string }{
		{"post", "POST", "", "Action=GetCallerIdentity&Version=2011-06-15", "application/x-www-form-urlencoded", ""},
		{"get", "GET", "Action=GetCallerIdentity&Version=2011-06-15", "", "", ""},
		{"duplicate", "POST", "", "Action=GetCallerIdentity&Action=AssumeRole&Version=2011-06-15", "application/x-www-form-urlencoded", "ValidationError"},
		{"mixed", "POST", "Version=2011-06-15", "Action=GetCallerIdentity", "application/x-www-form-urlencoded", "ValidationError"},
		{"unknown", "POST", "", "Action=GetCallerIdentity&Version=2011-06-15&Policy=x", "application/x-www-form-urlencoded", "ValidationError"},
		{"json", "POST", "", "Action=GetCallerIdentity&Version=2011-06-15", "application/json", "ValidationError"},
		{"charset", "POST", "", "Action=GetCallerIdentity&Version=2011-06-15", "application/x-www-form-urlencoded; charset=latin1", "ValidationError"},
		{"no-action", "POST", "", "Version=2011-06-15", "application/x-www-form-urlencoded", "MissingAction"},
		{"no-version", "POST", "", "Action=GetCallerIdentity", "application/x-www-form-urlencoded", "MissingParameter"},
		{"invalid-escape", "GET", "Action=%&Version=x", "", "", "InvalidQueryParameter"},
		{"invalid-utf8", "GET", "Action=%FF&Version=x", "", "", "ValidationError"},
		{"get-body", "GET", "Action=GetCallerIdentity&Version=2011-06-15", "x", "", "ValidationError"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://localhost/?"+tc.query, strings.NewReader(tc.body))
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			_, err := decode(r, []byte(tc.body))
			if (err != nil) != (tc.code != "") || err != nil && err.Code != tc.code {
				t.Fatalf("expected %s, got %v", tc.code, err)
			}
		})
	}
}

type brokenAudit struct {
	short bool
	panic bool
}

func (b brokenAudit) Write([]byte) (int, error) {
	if b.panic {
		panic("synthetic-panic-canary")
	}
	if b.short {
		return 0, nil
	}
	return 0, errors.New("synthetic-error-canary")
}

// M1-AUDIT-001: audit rejection/short writes/panics must never return identity.
func TestAuditFailureAndPanicRedaction(t *testing.T) {
	item := load(t).Vectors[0]
	for _, writer := range []io.Writer{brokenAudit{}, brokenAudit{short: true}, brokenAudit{panic: true}} {
		h, _ := setup(t, item, writer)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(t, item))
		if w.Code != 500 || strings.Contains(w.Body.String(), "GetCallerIdentityResult") || strings.Contains(w.Body.String(), "canary") {
			t.Fatal("failed audit disclosed identity or internal error")
		}
	}
	var audit bytes.Buffer
	h, _ := setup(t, item, &audit)
	h.config.Verifier.Lookup = func(context.Context, string) (sigv4.Credential, bool) { panic("synthetic-private-panic-canary") }
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(t, item))
	if w.Code != 500 || strings.Contains(w.Body.String(), "canary") || strings.Contains(audit.String(), "canary") {
		t.Fatal("panic details leaked")
	}
}

// M1-LIMIT-001: the 65th in-flight request is rejected without waiting.
func TestConcurrentHandlerLimit(t *testing.T) {
	item := load(t).Vectors[0]
	var audit bytes.Buffer
	h, _ := setup(t, item, &audit)
	lookup := h.config.Verifier.Lookup
	entered := make(chan struct{}, 64)
	release := make(chan struct{})
	h.config.Verifier.Lookup = func(ctx context.Context, key string) (sigv4.Credential, bool) {
		entered <- struct{}{}
		<-release
		return lookup(ctx, key)
	}
	var group sync.WaitGroup
	for i := 0; i < 64; i++ {
		group.Add(1)
		go func() { defer group.Done(); h.ServeHTTP(httptest.NewRecorder(), request(t, item)) }()
	}
	for i := 0; i < 64; i++ {
		<-entered
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(t, item))
	close(release)
	group.Wait()
	if w.Code != 503 {
		t.Fatal("concurrency limit failed")
	}
}

func FuzzQueryDecode(f *testing.F) {
	f.Add("Action=GetCallerIdentity&Version=2011-06-15")
	f.Add("Action=%FF&Action=another")
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 32<<10 {
			t.Skip()
		}
		r := httptest.NewRequest("POST", "https://localhost/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		values, err := decode(r, []byte(body))
		if err == nil && (len(values) != 2 || len(values["Action"]) != 1 || len(values["Version"]) != 1) {
			t.Fatal("ambiguous Query decode accepted")
		}
	})
}
