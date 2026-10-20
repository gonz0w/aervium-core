// SPDX-License-Identifier: BSD-3-Clause
package sigv4

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCanonicalQuerySeparatesNameAndValueOrdering(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"A-=2&A=9&A=1", "A=1&A=9&A-=2"},
		{"A%2F=2&A=1", "A=1&A%2F=2"},
		{"A%3D=2&A=1", "A=1&A%3D=2"},
		{"-=x&=z", "=z&-=x"},
		{"A-=z&A=a&A-=a&A-=a", "A=a&A-=a&A-=a&A-=z"},
	} {
		got, valid := canonicalQuery(tc.raw)
		if !valid || got != tc.want {
			t.Fatalf("canonical key/value ordering: got %q, want %q", got, tc.want)
		}
	}
}

func TestIndependentSDKPrefixQuerySignatures(t *testing.T) {
	data, err := os.ReadFile("testdata/query-order-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		SDKModule    string `json:"sdk_module"`
		SignerModule string `json:"signer_module"`
		Date         string
		Vectors      []struct {
			Name, URL, Scope string
			CanonicalQuery   string `json:"canonical_query"`
			SignedHeaders    string `json:"signed_headers"`
			Signature        string `json:"signature_hex"`
		}
	}
	if json.Unmarshal(data, &generated) != nil || len(generated.Vectors) != 3 || generated.SDKModule != "github.com/aws/aws-sdk-go-v2@v1.47.1" || generated.SignerModule != "github.com/aws/smithy-go@v1.28.1" {
		t.Fatal("invalid independent query fixture")
	}
	f := fixtures(t)
	when, err := time.Parse(time.RFC3339, generated.Date)
	if err != nil || generated.Date != f.Date {
		t.Fatal("fixture clock mismatch")
	}
	for _, item := range generated.Vectors {
		t.Run(item.Name, func(t *testing.T) {
			v, expected := fixtureVerifier(t, f, f.Vectors[1])
			r, err := http.NewRequest(http.MethodGet, item.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("X-Amz-Date", when.Format("20060102T150405Z"))
			r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+f.KeyID+"/"+item.Scope+", SignedHeaders="+item.SignedHeaders+", Signature="+item.Signature)
			got, valid := canonicalQuery(r.URL.RawQuery)
			if !valid || got != item.CanonicalQuery {
				t.Fatal("canonical query differs from pinned independent signer")
			}
			principal, failure := v.Verify(r, nil)
			expected.Principal.CredentialID = f.KeyID
			if failure != nil || principal != expected.Principal {
				t.Fatalf("independent query signature rejected: %v", failure)
			}
			if item.Name != "normal" {
				r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "Action-Trace=", "Action-Trace=tampered", 1)
				if _, failure := v.Verify(r, nil); failure == nil || failure.Code != "SignatureDoesNotMatch" {
					t.Fatal("tampered query accepted")
				}
			}
		})
	}
}
