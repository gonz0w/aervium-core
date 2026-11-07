// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func protectedFixture(t *testing.T) (string, Bundle) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b := Bundle{SchemaVersion: 1, Account: "000000000001", Region: "us-east-1", IAMEndpoint: "https://127.0.0.1:1", STSEndpoint: "https://127.0.0.1:2", CAFile: filepath.Join(dir, "ca.pem"), AccessKeyID: "TESTKEY", SecretAccessKey: "synthetic-only-secret", UserID: "synthetic-user", ARN: "arn:aws:iam::000000000001:user/bootstrap"}
	if err := os.WriteFile(b.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "credentials.json")
	writeBundle(t, path, b)
	return path, b
}
func writeBundle(t *testing.T, path string, b Bundle) {
	t.Helper()
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadProtectedFixture(t *testing.T) {
	path, b := protectedFixture(t)
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.bundle != b || len(f.ca) == 0 {
		t.Fatal("incorrect fixture")
	}
	report := Run(context.Background(), f)
	iamReport := RunIAM(context.Background(), f)
	if iamReport.Passed {
		t.Fatal("closed IAM endpoint passed")
	}
	roleReport := RunRoles(context.Background(), f)
	if roleReport.Passed {
		t.Fatal("closed role endpoint passed")
	}
	report.Cases = append(report.Cases, roleReport.Cases...)
	report.Cases = append(report.Cases, iamReport.Cases...)
	if report.Passed {
		t.Fatal("closed endpoints passed")
	}
	data, _ := json.Marshal(report)
	if strings.Contains(string(data), b.SecretAccessKey) || strings.Contains(string(data), b.AccessKeyID) {
		t.Fatal("report leaked credentials")
	}
}
func TestLoadRejectsUnsafeEndpoints(t *testing.T) {
	// Fixed identifiers keep URLs and userinfo out of native evidence labels.
	for _, tc := range []struct{ name, endpoint string }{
		{"aws-host", "https://sts.amazonaws.com:443"},
		{"dns-loopback", "https://localhost:443"},
		{"plaintext", "http://127.0.0.1:443"},
		{"non-loopback", "https://192.0.2.1:443"},
		{"missing-port", "https://127.0.0.1"},
		{"userinfo", "https://user@127.0.0.1:443"},
		{"non-root-path", "https://127.0.0.1:443/path"},
		{"query", "https://127.0.0.1:443/?Action=x"},
		{"fragment", "https://127.0.0.1:443/#x"},
		{"encoded-path", "https://127.0.0.1:443/%2f"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, b := protectedFixture(t)
			b.STSEndpoint = tc.endpoint
			writeBundle(t, path, b)
			if _, err := Load(path); err == nil {
				t.Fatal("unsafe endpoint accepted")
			}
		})
	}
}
func TestLoadRejectsUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"directory-mode", "bundle-mode", "ca-mode", "bundle-symlink", "ca-symlink", "ca-outside", "unknown-field", "duplicate-key", "trailing-json", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			path, b := protectedFixture(t)
			switch kind {
			case "directory-mode":
				if err := os.Chmod(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
			case "bundle-mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "ca-mode":
				if err := os.Chmod(b.CAFile, 0644); err != nil {
					t.Fatal(err)
				}
			case "bundle-symlink", "ca-symlink":
				target := path
				if kind == "ca-symlink" {
					target = b.CAFile
				}
				if err := os.Rename(target, target+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target+".original", target); err != nil {
					t.Fatal(err)
				}
			case "ca-outside":
				b.CAFile = filepath.Join(t.TempDir(), "ca.pem")
				writeBundle(t, path, b)
			default:
				data, _ := os.ReadFile(path)
				switch kind {
				case "unknown-field":
					data = append([]byte(`{"unknown":1,`), data[1:]...)
				case "duplicate-key":
					data = append([]byte(`{"region":"us-east-1",`), data[1:]...)
				case "trailing-json":
					data = append(data, []byte(` {}`)...)
				case "oversized":
					data = []byte(strings.Repeat(" ", 65<<10))
				}
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("unsafe fixture accepted")
			}
		})
	}
}
func TestGuardRejectsRequestsBeforeNetwork(t *testing.T) {
	guard := guardedTransport{base: nil, hosts: map[string]bool{"127.0.0.1:443": true}}
	for _, endpoint := range []string{"https://sts.amazonaws.com/", "http://127.0.0.1:443/", "https://127.0.0.1:444/", "https://127.0.0.1:443/other", "https://user@127.0.0.1:443/"} {
		request, err := http.NewRequest("GET", endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guard.RoundTrip(request); err == nil {
			t.Fatal("escaped guard")
		}
	}
	request, _ := http.NewRequest("GET", "https://127.0.0.1:443/", nil)
	request.Host = "sts.amazonaws.com"
	if _, err := guard.RoundTrip(request); err == nil {
		t.Fatal("foreign authority accepted")
	}
}
func FuzzUniqueJSON(f *testing.F) {
	for _, data := range []string{`{}`, `{"region":"a","region":"b"}`, `[] {}`, `{"x":[{}]}`} {
		f.Add([]byte(data))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		_ = uniqueJSON(data)
	})
}
