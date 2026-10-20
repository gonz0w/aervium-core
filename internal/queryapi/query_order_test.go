// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// IAM-SIGV4-001/002, M1-QUERY-002: unsupported fields are validated only after
// their independently signed raw query authenticates. They never become actions.
func TestSDKPrefixQueryAuthenticatesBeforeValidation(t *testing.T) {
	data, err := os.ReadFile("../sigv4/testdata/query-order-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Vectors []struct {
			Name, URL, Scope string
			SignedHeaders    string `json:"signed_headers"`
			Signature        string `json:"signature_hex"`
		}
	}
	if json.Unmarshal(data, &generated) != nil || len(generated.Vectors) != 3 {
		t.Fatal("invalid query fixture")
	}
	f := load(t)
	for _, item := range generated.Vectors {
		for _, mode := range []string{"original", "reordered", "tampered"} {
			t.Run(item.Name+"/"+mode, func(t *testing.T) {
				var audit bytes.Buffer
				h, _ := setup(t, f.Vectors[1], &audit)
				server := httptest.NewTLSServer(h)
				defer server.Close()
				client := server.Client()
				client.Timeout = 5 * time.Second
				r, err := http.NewRequest(http.MethodGet, item.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-Amz-Date", "20261001T120000Z")
				r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+f.KeyID+"/"+item.Scope+", SignedHeaders="+item.SignedHeaders+", Signature="+item.Signature)
				if mode == "reordered" {
					pairs := strings.Split(r.URL.RawQuery, "&")
					for i, j := 0, len(pairs)-1; i < j; i, j = i+1, j-1 {
						pairs[i], pairs[j] = pairs[j], pairs[i]
					}
					r.URL.RawQuery = strings.Join(pairs, "&")
				}
				if mode == "tampered" {
					r.URL.RawQuery += "&Tampered=DO_NOT_DISCLOSE"
				}
				// Dial only the disposable synthetic TLS server while preserving the
				// original signed Host authority and exact raw query on the wire.
				r.Host = r.URL.Host
				r.URL.Host = strings.TrimPrefix(server.URL, "https://")
				responseHTTP, err := client.Do(r)
				if err != nil {
					t.Fatal("synthetic TLS request failed")
				}
				body, err := io.ReadAll(io.LimitReader(responseHTTP.Body, 4097))
				closeErr := responseHTTP.Body.Close()
				if err != nil || closeErr != nil || len(body) > 4096 {
					t.Fatal("invalid bounded response")
				}
				status, code := http.StatusOK, ""
				if item.Name != "normal" {
					status, code = http.StatusBadRequest, "ValidationError"
				}
				if mode == "tampered" {
					status, code = http.StatusForbidden, "SignatureDoesNotMatch"
				}
				var response struct {
					Code string `xml:"Error>Code"`
					ID   string `xml:"RequestId"`
				}
				if xml.Unmarshal(body, &response) != nil || responseHTTP.StatusCode != status || response.Code != code {
					t.Fatalf("authentication/validation ordering: status %d, code %s", responseHTTP.StatusCode, response.Code)
				}
				var event auditEvent
				if json.Unmarshal(audit.Bytes(), &event) != nil || event.Code != code || event.RequestID != responseHTTP.Header.Get("X-Amzn-Requestid") || len(event.RequestID) != 32 {
					t.Fatal("uncorrelated audit result")
				}
				if code != "" && (response.ID != event.RequestID || strings.Contains(string(body), "GetCallerIdentityResult")) {
					t.Fatal("rejection disclosed identity or lost request ID")
				}
				if mode != "tampered" && event.PrincipalID != "fixture-user-id" {
					t.Fatal("signature did not resolve the known principal")
				}
				for _, sentinel := range []string{f.Secret, "public-fixture", "DO_NOT_DISCLOSE", r.Header.Get("Authorization")} {
					if strings.Contains(audit.String(), sentinel) || strings.Contains(string(body), sentinel) {
						t.Fatal("request material disclosed")
					}
				}
			})
		}
	}
}
