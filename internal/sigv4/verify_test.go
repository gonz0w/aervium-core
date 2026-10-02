// SPDX-License-Identifier: BSD-3-Clause
package sigv4

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type testVector struct {
	Name, Service, Method, URL, Body, Token string
	Headers                                 http.Header
}

type fixtureSet struct {
	SchemaVersion int `json:"schema_version"`
	Date, Secret  string
	KeyID         string `json:"key_id"`
	Vectors       []testVector
}

func fixtures(t testing.TB) fixtureSet {
	t.Helper()
	data, err := os.ReadFile("testdata/sdk-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixtureSet
	if err := json.Unmarshal(data, &f); err != nil || f.SchemaVersion != 1 || len(f.Vectors) != 6 {
		t.Fatal("invalid independent signing fixture")
	}
	return f
}

func fixtureRequest(t testing.TB, item testVector) *http.Request {
	t.Helper()
	r, err := http.NewRequest(item.Method, item.URL, strings.NewReader(item.Body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header = item.Headers.Clone()
	return r
}

func fixtureVerifier(t testing.TB, f fixtureSet, item testVector) (Verifier, Credential) {
	t.Helper()
	r := fixtureRequest(t, item)
	when, err := time.Parse(time.RFC3339, f.Date)
	if err != nil {
		t.Fatal(err)
	}
	credential := Credential{Principal: Principal{Account: "000000000001", UserID: "synthetic-user-id", ARN: "arn:aws:iam::000000000001:user/fixture"},
		Secret: f.Secret, Active: true}
	if item.Token != "" {
		credential.Temporary, credential.TokenHash, credential.Expires = true, sha256.Sum256([]byte(item.Token)), when.Add(time.Hour)
	}
	v := Verifier{Service: item.Service, Region: "us-east-1", Host: r.Host, Account: credential.Principal.Account, Clock: func() time.Time { return when },
		Lookup: func(_ context.Context, key string) (Credential, bool) { return credential, key == f.KeyID }}
	return v, credential
}

// IAM-SIGV4-001: expected signatures come only from the independent AWS signer.
func TestIndependentSDKVectors(t *testing.T) {
	f := fixtures(t)
	for _, item := range f.Vectors {
		t.Run(item.Name, func(t *testing.T) {
			v, credential := fixtureVerifier(t, f, item)
			principal, err := v.Verify(fixtureRequest(t, item), []byte(item.Body))
			credential.Principal.CredentialID = f.KeyID
			if err != nil || principal != credential.Principal {
				t.Fatalf("independent signature rejected: %v", err)
			}
		})
	}
}

// IAM-SIGV4-002: each alteration must fail, without exposing the request/secret.
func TestTamperedRequests(t *testing.T) {
	f := fixtures(t)
	item := f.Vectors[0]
	cases := []struct {
		name string
		edit func(*http.Request, *[]byte)
		code string
	}{
		{"body", func(_ *http.Request, b *[]byte) { (*b)[len(*b)-1] = '9' }, "SignatureDoesNotMatch"},
		{"host", func(r *http.Request, _ *[]byte) { r.Host = "other.bsdcloud.test" }, "SignatureDoesNotMatch"},
		{"region", func(r *http.Request, _ *[]byte) {
			r.Header.Set("Authorization", strings.ReplaceAll(r.Header.Get("Authorization"), "us-east-1", "us-west-2"))
		}, "SignatureDoesNotMatch"},
		{"service", func(r *http.Request, _ *[]byte) {
			r.Header.Set("Authorization", strings.ReplaceAll(r.Header.Get("Authorization"), "/sts/", "/iam/"))
		}, "SignatureDoesNotMatch"},
		{"key", func(r *http.Request, _ *[]byte) {
			r.Header.Set("Authorization", strings.ReplaceAll(r.Header.Get("Authorization"), f.KeyID, "UNKNOWNKEY"))
		}, "UnrecognizedClientException"},
		{"unsigned", func(r *http.Request, _ *[]byte) { r.Header.Del("Authorization") }, "MissingAuthenticationToken"},
		{"duplicate-auth", func(r *http.Request, _ *[]byte) { r.Header.Add("Authorization", r.Header.Get("Authorization")) }, "IncompleteSignature"},
		{"duplicate-date", func(r *http.Request, _ *[]byte) { r.Header.Add("X-Amz-Date", r.Header.Get("X-Amz-Date")) }, "IncompleteSignature"},
		{"date", func(r *http.Request, _ *[]byte) { r.Header.Set("X-Amz-Date", "invalid") }, "IncompleteSignature"},
		{"date-scope", func(r *http.Request, _ *[]byte) { r.Header.Set("X-Amz-Date", "20261002T120000Z") }, "IncompleteSignature"},
		{"missing-date", func(r *http.Request, _ *[]byte) { r.Header.Del("X-Amz-Date") }, "IncompleteSignature"},
		{"unsigned-amz-header", func(r *http.Request, _ *[]byte) { r.Header.Set("X-Amz-Extra", "value") }, "IncompleteSignature"},
		{"unknown-token", func(r *http.Request, _ *[]byte) { r.Header.Set("X-Amz-Security-Token", "synthetic-wrong-token") }, "UnrecognizedClientException"},
		{"path", func(r *http.Request, _ *[]byte) { r.URL.Path = "/other" }, "SignatureDoesNotMatch"},
		{"encoded-path", func(r *http.Request, _ *[]byte) { r.URL.RawPath = "/%2F" }, "SignatureDoesNotMatch"},
		{"signature", func(r *http.Request, _ *[]byte) {
			auth := r.Header.Get("Authorization")
			r.Header.Set("Authorization", auth[:len(auth)-1]+"f")
		}, "SignatureDoesNotMatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := fixtureVerifier(t, f, item)
			r, body := fixtureRequest(t, item), []byte(item.Body)
			tc.edit(r, &body)
			_, err := v.Verify(r, body)
			if err == nil || err.Code != tc.code {
				t.Fatalf("expected %s, got %v", tc.code, err)
			}
			if strings.Contains(err.Message, f.Secret) || strings.Contains(err.Message, f.KeyID) {
				t.Fatal("credential disclosed in public error")
			}
		})
	}
}

// IAM-SIGV4-003: exact window boundaries and credential/token lifetime.
func TestCredentialAndClockBoundaries(t *testing.T) {
	f := fixtures(t)
	item := f.Vectors[0]
	for _, offset := range []time.Duration{-15*time.Minute - time.Second, -15 * time.Minute, 15 * time.Minute, 15*time.Minute + time.Second} {
		t.Run(offset.String(), func(t *testing.T) {
			v, _ := fixtureVerifier(t, f, item)
			when := v.Clock().Add(offset)
			v.Clock = func() time.Time { return when }
			_, err := v.Verify(fixtureRequest(t, item), []byte(item.Body))
			outside := offset < -15*time.Minute || offset > 15*time.Minute
			if (err != nil) != outside || (err != nil && err.Code != "RequestExpired") {
				t.Fatalf("unexpected window result: %v", err)
			}
		})
	}
	for _, mode := range []string{"inactive", "absent", "foreign-account"} {
		t.Run(mode, func(t *testing.T) {
			v, credential := fixtureVerifier(t, f, item)
			if mode == "inactive" {
				credential.Active = false
			}
			if mode == "foreign-account" {
				credential.Principal.Account = "000000000002"
			}
			v.Lookup = func(context.Context, string) (Credential, bool) { return credential, mode != "absent" }
			_, err := v.Verify(fixtureRequest(t, item), []byte(item.Body))
			if err == nil || err.Code != "UnrecognizedClientException" {
				t.Fatalf("invalid credential accepted: %v", err)
			}
		})
	}
	session := f.Vectors[4]
	for _, mode := range []string{"expired", "missing", "wrong", "duplicate", "wrong-binding"} {
		t.Run("session-"+mode, func(t *testing.T) {
			v, credential := fixtureVerifier(t, f, session)
			r := fixtureRequest(t, session)
			code := "UnrecognizedClientException"
			switch mode {
			case "expired":
				credential.Expires = v.Clock()
				code = "ExpiredTokenException"
			case "missing":
				r.Header.Del("X-Amz-Security-Token")
			case "wrong":
				r.Header.Set("X-Amz-Security-Token", "synthetic-wrong-token")
			case "duplicate":
				r.Header.Add("X-Amz-Security-Token", session.Token)
				code = "IncompleteSignature"
			case "wrong-binding":
				credential.TokenHash = sha256.Sum256([]byte("synthetic-other-session"))
			}
			v.Lookup = func(context.Context, string) (Credential, bool) { return credential, true }
			_, err := v.Verify(r, []byte(session.Body))
			if err == nil || err.Code != code {
				t.Fatalf("session failure expected %s, got %v", code, err)
			}
		})
	}
}

func TestCanonicalQueryEncoding(t *testing.T) {
	got, valid := canonicalQuery("B=two+words&A=%2F&A=%25&Empty=&UTF8=%CE%B2")
	if !valid || got != "A=%25&A=%2F&B=two%20words&Empty=&UTF8=%CE%B2" {
		t.Fatalf("invalid canonical query: %q", got)
	}
	for _, bad := range []string{"bad=%", "bad=%GG", "bad=semi;colon"} {
		if _, valid := canonicalQuery(bad); valid {
			t.Fatal("invalid query accepted")
		}
	}
}

func FuzzAuthorization(f *testing.F) {
	for _, v := range fixtures(f).Vectors {
		f.Add(v.Headers.Get("Authorization"))
	}
	f.Add("")
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 16<<10 {
			t.Skip()
		}
		a, valid := parseAuthorization(value)
		if valid && (a.keyID == "" || len(a.signature) != 64 || len(a.headers) == 0) {
			t.Fatal("invalid parsed authorization")
		}
	})
}

func FuzzCanonicalQuery(f *testing.F) {
	f.Add("Action=GetCallerIdentity&Version=2011-06-15")
	f.Add("value=%CE%B2&value=two+words")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 16<<10 {
			t.Skip()
		}
		canonical, valid := canonicalQuery(raw)
		if valid {
			again, ok := canonicalQuery(canonical)
			if !ok || again != canonical {
				t.Fatal("canonical query is not stable")
			}
		}
	})
}
