// SPDX-License-Identifier: BSD-3-Clause
package durableendpoint

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/secretformat"
)

func fixture(t *testing.T) (*Validator, ActiveRow) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	b := Binding{[16]byte{1}, "000000000001"}
	a := ActiveRow{b, 1, 1, [16]byte{3}, [16]byte{4}, [16]byte{5}, 3, 4, 5}
	v, e := New(ctx, a)
	if e != nil {
		t.Fatal(e)
	}
	return v, a
}
func lifetimes(t *testing.T, v *Validator, a ActiveRow) {
	t.Helper()
	for i, id := range [][16]byte{a.CA, a.Leaf, a.Cursor} {
		if v.AddLifetime(LifetimeRow{a.Binding, id, uint16(3 + i), uint16(1 + i)}) != nil {
			t.Fatal("lifetime")
		}
	}
}
func secret(a ActiveRow, p uint16) SecretRow {
	ids := [3][16]byte{a.CA, a.Leaf, a.Cursor}
	n := 214
	if p == 5 {
		n = 108
	}
	b := make([]byte, n)
	copy(b, "AERVSEC\x00")
	binary.BigEndian.PutUint16(b[8:10], 1)
	b[10] = 1
	b[11] = byte(p)
	key := [16]byte{9}
	copy(b[12:28], key[:])
	binary.BigEndian.PutUint32(b[28:32], uint32(n-32))
	return SecretRow{a.Binding, ids[p-3], key, p, 1, 1, 1, b}
}

// These objects test decoded PUBLIC profile fields only. They are NOT parsed
// DER, signed certificates, private keys or a qualified positive chain fixture.
// No key/certificate is generated or used by any test in this package.
func publicProfile(p uint16) *x509.Certificate {
	curve := elliptic.P256()
	point, _ := hex.DecodeString("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
	pub, _ := ecdsa.ParseUncompressedPublicKey(curve, point)
	c := &x509.Certificate{Version: 3, SignatureAlgorithm: x509.ECDSAWithSHA256, PublicKeyAlgorithm: x509.ECDSA, PublicKey: pub, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, MaxPathLen: -1}
	cn := "Aervium local CA"
	oids := []struct {
		id       string
		critical bool
	}{{"2.5.29.15", true}, {"2.5.29.19", true}}
	if p == 3 {
		c.IsCA = true
		c.MaxPathLen = 0
		c.MaxPathLenZero = true
		c.KeyUsage |= x509.KeyUsageCertSign
		encoded, _ := pub.Bytes()
		sum := sha256.Sum256(encoded)
		c.SubjectKeyId = bytes.Clone(sum[:20])
		oids = append(oids, struct {
			id       string
			critical bool
		}{"2.5.29.14", false})
	} else {
		cn = "Aervium loopback endpoint"
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		c.DNSNames = []string{"localhost"}
		c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.ParseIP("::1")}
		c.AuthorityKeyId = bytes.Repeat([]byte{1}, 20)
		for _, id := range []string{"2.5.29.37", "2.5.29.35", "2.5.29.17"} {
			oids = append(oids, struct {
				id       string
				critical bool
			}{id, false})
		}
	}
	c.RawSubject = subject(cn)
	for _, o := range oids {
		var id asn1.ObjectIdentifier
		for _, part := range strings.Split(o.id, ".") {
			n := 0
			for _, b := range []byte(part) {
				n = n*10 + int(b-'0')
			}
			id = append(id, n)
		}
		c.Extensions = append(c.Extensions, pkix.Extension{Id: id, Critical: o.critical, Value: []byte{0x30, 0}})
	}
	return c
}
func TestDurableEndpointPurePublicProfileFields(t *testing.T) {
	for _, p := range []uint16{3, 4} {
		if !profile(publicProfile(p), p) {
			t.Fatal("public profile fields refused", p)
		}
	}
	for _, kind := range []string{"version", "curve", "signature", "subject", "basic", "usage", "extension", "critical", "duplicate", "unknown-critical", "email", "uri", "dns", "ip", "eku", "aki", "ca-ski", "ca-path", "ca-usage"} {
		t.Run(kind, func(t *testing.T) {
			p := uint16(4)
			if strings.HasPrefix(kind, "ca-") {
				p = 3
			}
			c := publicProfile(p)
			switch kind {
			case "version":
				c.Version = 2
			case "curve":
				c.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P384()}
			case "signature":
				c.SignatureAlgorithm = x509.ECDSAWithSHA384
			case "subject":
				c.RawSubject = subject("other")
			case "basic":
				c.BasicConstraintsValid = false
			case "usage":
				c.KeyUsage |= x509.KeyUsageKeyEncipherment
			case "extension":
				c.Extensions = append(c.Extensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}})
			case "critical":
				c.Extensions[0].Critical = false
			case "duplicate":
				c.Extensions[1] = c.Extensions[0]
			case "unknown-critical":
				c.UnhandledCriticalExtensions = []asn1.ObjectIdentifier{{1, 2, 3}}
			case "email":
				c.EmailAddresses = []string{"unrelated@example.invalid"}
			case "uri":
				c.URIs = []*url.URL{{Scheme: "https", Host: "unrelated.invalid"}}
			case "dns":
				c.DNSNames = []string{"*.localhost"}
			case "ip":
				c.IPAddresses[1] = net.IPv4(127, 0, 0, 2)
			case "eku":
				c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
			case "aki":
				c.AuthorityKeyId = nil
			case "ca-ski":
				c.SubjectKeyId[0] ^= 1
			case "ca-path":
				c.MaxPathLen = 1
			case "ca-usage":
				c.KeyUsage = x509.KeyUsageCertSign
			}
			if profile(c, p) {
				t.Fatal("profile violation accepted")
			}
		})
	}
}
func TestDurableEndpointPureRowsRequireCompleteBoundSets(t *testing.T) {
	v, a := fixture(t)
	lifetimes(t, v, a)
	for p := uint16(3); p <= 5; p++ {
		r := secret(a, p)
		if v.AddSecret(r) != nil {
			t.Fatal("bounded envelope header")
		}
		r.Envelope[0] = 0
		if v.state.secrets[p-3].Envelope[0] != 'A' {
			t.Fatal("caller ciphertext alias retained")
		}
	}
	if _, e := v.Finish(); e != ErrEndpoint {
		t.Fatal("missing actual certificates admitted")
	}
	copy := *v
	if copy.AddLifetime(LifetimeRow{a.Binding, [16]byte{6}, 5, 4}) != ErrEndpoint {
		t.Fatal("failed copy revived")
	}
	for _, kind := range []string{"staging", "foreign-context", "purpose", "slot", "contract", "zero-key", "header-key", "header-purpose", "length", "header-length", "magic"} {
		t.Run(kind, func(t *testing.T) {
			v, a := fixture(t)
			lifetimes(t, v, a)
			r := secret(a, 3)
			switch kind {
			case "staging":
				r.RecordID = [16]byte{9}
				if v.AddLifetime(LifetimeRow{a.Binding, r.RecordID, 3, 4}) != nil {
					t.Fatal("synthetic staging lifetime")
				}
			case "foreign-context":
				r.Binding.Account = "999999999999"
			case "purpose":
				r.Purpose = 2
			case "slot":
				r.Slot = 3
			case "contract":
				r.PayloadContract = 2
			case "zero-key":
				r.WrappingKeyID = [16]byte{}
			case "header-key":
				r.Envelope[12] ^= 1
			case "header-purpose":
				r.Envelope[11] = 4
			case "length":
				r.Envelope = r.Envelope[:76]
			case "header-length":
				r.Envelope[31] ^= 1
			case "magic":
				r.Envelope[0] = 'X'
			}
			if v.AddSecret(r) != ErrEndpoint {
				t.Fatal("bad secret accepted")
			}
		})
	}
}
func TestDurableEndpointPureHistoryBoundsAliasesAndCancellation(t *testing.T) {
	v, a := fixture(t)
	for i := uint16(1); i <= 4096; i++ {
		var id [16]byte
		binary.BigEndian.PutUint16(id[14:], i)
		if v.AddLifetime(LifetimeRow{a.Binding, id, 5, i}) != nil {
			t.Fatal("bounded history", i)
		}
	}
	if !v.HasRecord([16]byte{15: 1}) {
		t.Fatal("metadata membership")
	}
	if v.AddLifetime(LifetimeRow{a.Binding, [16]byte{8}, 5, 1}) != ErrEndpoint {
		t.Fatal("history overflow accepted")
	}
	for _, kind := range []string{"slot-alias", "id-alias", "zero-id", "purpose", "slot-zero", "foreign"} {
		t.Run(kind, func(t *testing.T) {
			v, a := fixture(t)
			r := LifetimeRow{a.Binding, a.CA, 3, 1}
			if v.AddLifetime(r) != nil {
				t.Fatal("initial")
			}
			switch kind {
			case "slot-alias":
				r.RecordID = a.Leaf
			case "id-alias":
				r.Slot = 2
			case "zero-id":
				r.RecordID = [16]byte{}
				r.Slot = 2
			case "purpose":
				r.Purpose = 6
				r.RecordID = a.Leaf
				r.Slot = 2
			case "slot-zero":
				r.RecordID = a.Leaf
				r.Slot = 0
			case "foreign":
				r.Binding.Environment[0]++
				r.Slot = 2
				r.RecordID = a.Leaf
			}
			if v.AddLifetime(r) != ErrEndpoint {
				t.Fatal("invalid lifetime accepted")
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	v, e := New(ctx, a)
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	if v.AddLifetime(LifetimeRow{a.Binding, a.CA, 3, 1}) != ErrEndpoint {
		t.Fatal("canceled admission")
	}
	if _, e = New(context.Background(), a); e != ErrEndpoint {
		t.Fatal("unbounded context")
	}
	a.Leaf = a.CA
	if _, e = New(context.Background(), a); e != ErrEndpoint {
		t.Fatal("active alias")
	}
}
func TestDurableEndpointPureDERRefusalAndDetachedCopies(t *testing.T) {
	v, a := fixture(t)
	lifetimes(t, v, a)
	b := []byte{0x30, 0}
	r := CertificateRow{Binding: a.Binding, RecordID: a.CA, IssuerID: a.CA, Purpose: 3, IssuerPurpose: 3, Contract: 1, DER: b, Digest: sha256.Sum256(b), Serial: [16]byte{1}, Issued: UTC{Seconds: 1}, NotBeforeSeconds: 1, NotAfterSeconds: 31536001}
	if v.AddCertificate(r, nil) != ErrEndpoint {
		t.Fatal("malformed DER admitted")
	}
	// Copy-only behavior of a detached result is tested with synthetic private
	// state. This does not manufacture a positive certificate/chain validation.
	s := Snapshot{&snapshotState{binding: a.Binding, active: a, caDER: []byte{1}, leafDER: []byte{2}, secrets: [3]SecretRow{secret(a, 3), secret(a, 4), secret(a, 5)}}}
	rows, e := s.Secrets()
	if e != nil {
		t.Fatal(e)
	}
	rows[0].Envelope[0] = 0
	if s.state.secrets[0].Envelope[0] != 'A' {
		t.Fatal("snapshot exposes ciphertext alias")
	}
	ca, leaf, e := s.Certificates()
	if e != nil {
		t.Fatal(e)
	}
	ca[0] = 3
	leaf[0] = 4
	if s.state.caDER[0] != 1 || s.state.leafDER[0] != 2 {
		t.Fatal("snapshot exposes DER alias")
	}
	if s.CheckAt(UTC{Seconds: 1}) != ErrEndpoint || s.CheckPrivate(nil) != ErrEndpoint {
		t.Fatal("synthetic data grants use")
	}
	if CheckActiveMaterial(a.Binding, s.state.secrets, []byte{0x30, 0}, []byte{0x30, 0}, UTC{Seconds: 1}, nil) != ErrEndpoint {
		t.Fatal("unowned active material admitted")
	}
	for _, x := range []any{v, *v, s, rows[0]} {
		if !strings.Contains(fmt.Sprintf("%#v", x), "redacted") {
			t.Fatal("unredacted internals")
		}
	}
}

func TestDurableEndpointPureActiveTransferRejectsUnboundRows(t *testing.T) {
	_, a := fixture(t)
	for _, kind := range []string{"empty-ring-malformed-DER", "foreign-context", "purpose", "duplicate-ID", "contract", "header", "key-zero"} {
		t.Run(kind, func(t *testing.T) {
			rows := [3]SecretRow{secret(a, 3), secret(a, 4), secret(a, 5)}
			switch kind {
			case "foreign-context":
				rows[0].Binding.Account = "999999999999"
			case "purpose":
				rows[0].Purpose = 4
			case "duplicate-ID":
				rows[1].RecordID = rows[0].RecordID
			case "contract":
				rows[0].EnvelopeContract = 2
			case "header":
				rows[0].Envelope[0] = 0
			case "key-zero":
				rows[0].WrappingKeyID = [16]byte{}
			}
			// Empty means no real/test key material exists. All cases must refuse
			// before any typed private open or signer could be obtained.
			if CheckActiveMaterial(a.Binding, rows, []byte{0x30, 0}, []byte{0x30, 0}, UTC{Seconds: 1}, &secretformat.KeyRing{}) != ErrEndpoint {
				t.Fatal("unbound active DTO accepted")
			}
		})
	}
}
