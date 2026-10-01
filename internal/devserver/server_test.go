// SPDX-License-Identifier: BSD-3-Clause
package devserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func startTest(t *testing.T, audit io.Writer) *Server {
	t.Helper()
	s, err := Start(Config{Account: "000000000001", IAMListen: "127.0.0.1:0", STSListen: "127.0.0.1:0", Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := s.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return s
}
func readBundle(t *testing.T, s *Server) Bundle {
	t.Helper()
	data, err := os.ReadFile(s.Info.BundlePath)
	if err != nil {
		t.Fatal(err)
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTLSBundleLifecycle(t *testing.T) {
	s := startTest(t, io.Discard)
	b := readBundle(t, s)
	for path, mode := range map[string]os.FileMode{filepath.Dir(s.Info.BundlePath): 0700, s.Info.BundlePath: 0600, b.CAFile: 0600} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("unprotected fixture: %s", path)
		}
	}
	data, _ := json.Marshal(s.Info)
	if bytes.Contains(data, []byte(b.SecretAccessKey)) || bytes.Contains(data, []byte(b.AccessKeyID)) {
		t.Fatal("startup metadata leaked credentials")
	}
	if len(b.AccessKeyID) != 20 || len(b.SecretAccessKey) != 40 || len(b.UserID) != 21 {
		t.Fatal("invalid generated credential lengths")
	}
	ca, err := os.ReadFile(b.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	for _, endpoint := range []string{b.STSEndpoint, b.IAMEndpoint} {
		response, err := client.Get(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 403 {
			t.Fatalf("unexpected unsigned status %d", response.StatusCode)
		}
	}
	untrusted := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}}, Timeout: time.Second}
	if response, err := untrusted.Get(b.STSEndpoint); err == nil {
		response.Body.Close()
		t.Fatal("untrusted CA accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(s.Info.BundlePath)); !os.IsNotExist(err) {
		t.Fatal("bundle survived shutdown")
	}
	if response, err := client.Get(b.STSEndpoint); err == nil {
		response.Body.Close()
		t.Fatal("listener survived shutdown")
	}
	next := startTest(t, io.Discard)
	n := readBundle(t, next)
	if b.AccessKeyID == n.AccessKeyID || b.SecretAccessKey == n.SecretAccessKey || b.UserID == n.UserID {
		t.Fatal("restart reused identity")
	}
	nextCA, _ := os.ReadFile(n.CAFile)
	if bytes.Equal(ca, nextCA) {
		t.Fatal("restart reused CA")
	}
}

func TestRejectNonLoopback(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:443", "localhost:0", ":0", "127.0.0.1", "127.0.0.1:"} {
		if s, err := Start(Config{Account: "000000000001", IAMListen: address, STSListen: "127.0.0.1:0", Audit: io.Discard}); err == nil {
			s.Close(context.Background())
			t.Fatalf("accepted %s", address)
		}
	}
	for _, account := range []string{"", "00000000000", "00000000000a", "0000000000001"} {
		if s, err := Start(Config{Account: account, IAMListen: "127.0.0.1:0", STSListen: "127.0.0.1:0", Audit: io.Discard}); err == nil {
			s.Close(context.Background())
			t.Fatal("accepted invalid account")
		}
	}
}

func TestBothListenersShareSynchronizedAudit(t *testing.T) {
	var audit bytes.Buffer
	s := startTest(t, &audit)
	b := readBundle(t, s)
	ca, _ := os.ReadFile(b.CAFile)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			endpoint := b.STSEndpoint
			if i%2 == 0 {
				endpoint = b.IAMEndpoint
			}
			response, err := client.Get(endpoint)
			if err != nil {
				t.Error(err)
				return
			}
			response.Body.Close()
			if response.StatusCode != 403 {
				t.Error("unexpected response")
			}
		}(i)
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	if len(lines) != 32 {
		t.Fatalf("lost audit events: %d", len(lines))
	}
	for _, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatal("interleaved audit records")
		}
	}
}
