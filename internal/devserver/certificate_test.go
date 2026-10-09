// SPDX-License-Identifier: BSD-3-Clause
package devserver

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

// M1-NATIVE-001: the issuer binding must also satisfy strict X.509 clients.
func TestDeveloperCertificateIssuerBinding(t *testing.T) {
	certificate, caPEM, err := makeCertificate()
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatal("invalid CA PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(certificate.Certificate) != 2 || !bytes.Equal(certificate.Certificate[1], ca.Raw) {
		t.Fatal("served chain does not contain the trusted CA")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(ca.SubjectKeyId) == 0 || len(leaf.AuthorityKeyId) == 0 || !bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId) {
		t.Fatal("leaf authority key identifier must bind to the issued CA subject key identifier")
	}
	if !bytes.Equal(leaf.RawIssuer, ca.RawSubject) || leaf.CheckSignatureFrom(ca) != nil {
		t.Fatal("leaf issuer or signature does not bind to the trusted CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.invalid"}); err == nil {
		t.Fatal("foreign hostname accepted")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: x509.NewCertPool(), DNSName: "127.0.0.1"}); err == nil {
		t.Fatal("untrusted issuer accepted")
	}
}
