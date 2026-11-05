// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Operator transport can add only /health on the original TLS authorities.
func TestDiagnosticTransportIsolationAndResponseBounds(t *testing.T) {
	var body atomic.Value
	body.Store(`{"unexpected_field":"synthetic-private-canary"}`)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	defer server.Close()
	fixture := Fixture{bundle: Bundle{Account: "000000000001", Region: "us-east-1", IAMEndpoint: server.URL, STSEndpoint: server.URL}, ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
	sdk, _, closeSDK := newClient(fixture)
	defer closeSDK()
	if response, err := sdk.Get(server.URL + "/health"); err == nil {
		response.Body.Close()
		t.Fatal("ordinary compatibility client used operator path")
	}
	operator, _, closeOperator := newHTTPClient(fixture, true)
	defer closeOperator()
	response, err := operator.Get(server.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if requests.Load() != 1 {
		t.Fatal("health request did not use explicit CA")
	}
	for _, suffix := range []string{"/admin", "/health/", "/%68ealth", "/health#fragment"} {
		request, _ := http.NewRequest(http.MethodGet, server.URL+suffix, nil)
		if response, err := operator.Do(request); err == nil {
			response.Body.Close()
			t.Fatal("operator guard expanded beyond health")
		}
	}
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/health", nil)
	request.Host = "sts.amazonaws.com"
	if response, err := operator.Do(request); err == nil {
		response.Body.Close()
		t.Fatal("operator accepted foreign signing authority")
	}
	// Known authority does not permit a different port, DNS name or plain HTTP.
	guard := guardedTransport{hosts: map[string]bool{}, diagnostics: true}
	for _, target := range []string{"https://sts.amazonaws.com/health", "http://127.0.0.1:443/health", "https://127.0.0.1:443/health"} {
		request, _ := http.NewRequest(http.MethodGet, target, nil)
		if _, err := guard.RoundTrip(request); err == nil {
			t.Fatal("operator reached unallowlisted authority")
		}
	}
	for _, wire := range []string{body.Load().(string), strings.Repeat(" ", 33<<10), `{"schema_version":1,"schema_version":1}`, `{}`} {
		body.Store(wire)
		if _, _, ok := fetchDiagnostics(context.Background(), operator, fixture.bundle, "sts"); ok {
			t.Fatal("invalid diagnostic response accepted")
		}
	}
	report := RunDiagnostics(context.Background(), fixture)
	data, _ := json.Marshal(report)
	if report.Passed || strings.Contains(string(data), "canary") {
		t.Fatal("invalid operator endpoint passed or echoed response")
	}
}
