// SPDX-License-Identifier: BSD-3-Clause
package devserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func healthClient(t *testing.T, b Bundle) *http.Client {
	t.Helper()
	ca, err := os.ReadFile(b.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("bad CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	// Correctness checks also run under TCG/race instrumentation. Keep requests
	// bounded without treating a one-second TLS setup as a health assertion.
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}
func fetchHealth(t *testing.T, client *http.Client, endpoint string) (Health, int, []byte) {
	t.Helper()
	response, err := client.Get(endpoint + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 32<<10))
	if err != nil {
		t.Fatal(err)
	}
	var value Health
	if json.Unmarshal(data, &value) != nil || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" {
		t.Fatal("invalid health contract")
	}
	return value, response.StatusCode, data
}

// Health correctness checks allow bounded slow TLS setup on emulated race runs.
func TestHealthClientAllowsSlowVerifiedTLSConnection(t *testing.T) {
	s := startTest(t, io.Discard)
	b := readBundle(t, s)
	client := healthClient(t, b)
	transport := client.Transport.(*http.Transport)
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		timer := time.NewTimer(1100 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return dialer.DialContext(ctx, network, address)
		}
	}
	h, status, _ := fetchHealth(t, client, b.IAMEndpoint)
	if status != http.StatusOK || !h.Ready || h.Audit != "unproven" {
		t.Fatal("slow verified TLS health request failed")
	}
}

// M1-AUDIT-001: health is an isolated aggregate operator surface over explicit TLS.
func TestHealthAggregatesAndRouting(t *testing.T) {
	var audit bytes.Buffer
	s := startTest(t, &audit)
	b := readBundle(t, s)
	client := healthClient(t, b)
	for service, endpoint := range map[string]string{"iam": b.IAMEndpoint, "sts": b.STSEndpoint} {
		h, status, data := fetchHealth(t, client, endpoint)
		if status != 200 || !h.Ready || h.Service != service || h.Audit != "unproven" || h.SchemaVersion != 1 || h.Account != b.Account || h.Region != b.Region || h.Objects.Users != 1 || h.Objects.AccessKeys != 1 || h.Counters.Requests != 0 {
			t.Fatal("health startup state wrong")
		}
		for _, secret := range []string{b.AccessKeyID, b.SecretAccessKey, b.UserID, b.ARN, s.Info.BundlePath, b.CAFile} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("health leaked resource or fixture detail")
			}
		}
		next, _, _ := fetchHealth(t, client, endpoint)
		if next.Counters.Requests != 0 || audit.Len() != 0 {
			t.Fatal("health poll entered Query counters/audit")
		}
	}
	response, err := client.Get(b.IAMEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	h, _, _ := fetchHealth(t, client, b.IAMEndpoint)
	other, _, _ := fetchHealth(t, client, b.STSEndpoint)
	if h.Audit != "accepted" || h.Counters.Requests != 1 || h.Counters.Rejections["authentication"] != 1 || other.Counters.Requests != 0 || other.Audit != "accepted" {
		t.Fatal("service or shared audit diagnostics wrong")
	}
	tests := []struct {
		method, target, body, host string
		status                     int
	}{
		{"POST", "/health", "", "", 405},
		{"GET", "/health?canary=secret", "", "", 400},
		{"GET", "/health?", "", "", 400},
		{"GET", "/%68ealth", "", "", 400},
		{"GET", "/health", "synthetic-private-canary", "", 400},
		{"GET", "/health", "", "untrusted-host-canary", 400},
		{"GET", "/health/", "", "", 400},
	}
	for _, tc := range tests {
		request, _ := http.NewRequest(tc.method, b.STSEndpoint+tc.target, strings.NewReader(tc.body))
		if tc.host != "" {
			request.Host = tc.host
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != tc.status || bytes.Contains(data, []byte("canary")) {
			t.Fatal("health accepted invalid request or reflected input")
		}
	}
}

type switchAudit struct{ mode atomic.Int32 }

func (w *switchAudit) Write(data []byte) (int, error) {
	switch w.mode.Load() {
	case 1:
		return 0, errors.New("synthetic-private-canary")
	case 2:
		return 0, nil
	case 3:
		panic("synthetic-private-canary")
	}
	return len(data), nil
}
func TestHealthReportsAuditFailureAndRecovery(t *testing.T) {
	for _, mode := range []int32{1, 2, 3} {
		w := &switchAudit{}
		w.mode.Store(mode)
		s := startTest(t, w)
		b := readBundle(t, s)
		client := healthClient(t, b)
		response, err := client.Get(b.IAMEndpoint)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		for _, endpoint := range []string{b.IAMEndpoint, b.STSEndpoint} {
			h, status, data := fetchHealth(t, client, endpoint)
			if status != 503 || h.Ready || h.Audit != "failed" || bytes.Contains(data, []byte("canary")) {
				t.Fatal("failed audit still ready or leaked error")
			}
		}
		if h, _, _ := fetchHealth(t, client, b.IAMEndpoint); h.Counters.Rejections["internal"] != 1 {
			t.Fatal("failed audit outcome missing")
		}
		w.mode.Store(0)
		response, err = client.Get(b.STSEndpoint)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		h, status, _ := fetchHealth(t, client, b.IAMEndpoint)
		if status != 200 || !h.Ready || h.Audit != "accepted" {
			t.Fatal("audit recovery not reflected")
		}
		s.ready.Store(false)
		h, status, _ = fetchHealth(t, client, b.STSEndpoint)
		if status != 503 || h.Ready {
			t.Fatal("shutdown readiness not reflected")
		}
	}
}
