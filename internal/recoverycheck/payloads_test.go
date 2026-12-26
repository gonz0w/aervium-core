// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func fixtureTLSKey(t *testing.T, value byte) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{value}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Issue only in memory using the synthetic keys that testEnvelope wraps.
func recoveryChain(t *testing.T, caValue, leafValue byte, start int64) ([]byte, []byte) {
	t.Helper()
	caKey, leafKey := fixtureTLSKey(t, caValue), fixtureTLSKey(t, leafValue)
	point, err := caKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(point)
	at := time.Unix(start, 0).UTC()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Aervium local CA"},
		NotBefore: at, NotAfter: at.Add(365 * 24 * time.Hour), BasicConstraintsValid: true,
		IsCA: true, MaxPathLenZero: true, SubjectKeyId: digest[:20],
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Aervium loopback endpoint"},
		NotBefore: at, NotAfter: at.Add(30 * 24 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return caDER, leafDER
}

// Synthetic v1 envelopes for the two versions from stagingFixture.
// There is no production encryption or reservation path here.
func testEnvelope(t *testing.T, c secretformat.Context, value byte) []byte {
	t.Helper()
	var payload []byte
	var err error
	switch c.Purpose {
	case secretformat.IAMSigning, secretformat.STSSigning:
		payload, err = secretformat.EncodeSigning(c.Purpose, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 30)))
	case secretformat.TLSCA, secretformat.TLSLeaf:
		k := fixtureTLSKey(t, value)
		der, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		payload, err = secretformat.EncodeTLS(c.Purpose, der)
	case secretformat.PaginationHMAC:
		payload, err = secretformat.EncodePagination([32]byte{value})
	}
	if err != nil || len(payload) == 0 || len(payload) > 4112 {
		t.Fatal("invalid synthetic payload")
	}
	block, err := aes.NewCipher(bytes.Repeat([]byte{11 * c.WrappingKey[0]}, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 32)
	copy(header, "AERVSEC\x00")
	header[9], header[10], header[11] = 1, 1, byte(c.Purpose)
	copy(header[12:], c.WrappingKey[:])
	binary.BigEndian.PutUint32(header[28:], uint32(len(payload)+28))
	aad := bytes.Join([][]byte{[]byte("aervium/secret-aad/v1\x00"), header, c.Environment[:], []byte(c.Account), c.Record[:]}, nil)
	return aead.Seal(header, nil, payload, aad)
}

func sealFixture(t *testing.T, old *statecontrol.HydratedState) {
	t.Helper()
	for i := range old.Credentials {
		r := &old.Credentials[i].Secret
		r.Bytes = testEnvelope(t, r.Context, r.Context.Record[0])
	}
	for i := range old.Endpoint.Secrets {
		r := &old.Endpoint.Secrets[i]
		ctx := secretformat.Context{Environment: r.Binding.Environment, Account: r.Binding.Account, Record: r.RecordID, WrappingKey: r.WrappingKeyID, Purpose: secretformat.Purpose(r.Purpose)}
		r.Envelope = testEnvelope(t, ctx, ctx.Record[0])
	}
}

func TestRecoveryPayloadInspection(t *testing.T) {
	for _, reset := range []bool{false, true} {
		old, _, _ := stagingFixture(t)
		old.Endpoint.CA, old.Endpoint.Leaf = recoveryChain(t, 33, 34, 100)
		sealFixture(t, &old)
		stage, keys := planFixture(t, old)
		c, f := replacements(reset)
		keys.History[3].Attempts = c.Attempts
		for i := range c.Rewrapped {
			r := &c.Rewrapped[i]
			r.Bytes = testEnvelope(t, r.Context, r.Context.Record[0])
		}
		var fresh *FreshAuthority
		if reset {
			fresh = &f
			f.CA, f.Leaf = recoveryChain(t, 43, 44, c.Decision.Seconds)
			f.Signing.Bytes = testEnvelope(t, f.Signing.Context, 11)
			for i := range f.Secrets {
				r := &f.Secrets[i]
				r.Bytes = testEnvelope(t, r.Context, r.Context.Record[0])
			}
		}
		check := func(want Image) {
			t.Helper()
			proposal, err := stage.build(keys, c, fresh)
			if err != nil {
				t.Fatal("metadata fixture rejected", err)
			}
			o := Observation{keys, proposal.State.Iterator(), proposal.Pair[:]}
			var got Image
			if reset {
				got, err = stage.InspectRestorePayloads(o, c, f)
			} else {
				got, err = stage.InspectRotationPayloads(o, c)
			}
			if got != want || want == Unresolved && err != statecontrol.ErrRejected || want != Unresolved && err != nil {
				t.Fatal("unexpected payload verdict", got, err)
			}
		}
		check(ReplacementAuthority)
		originalDecision := c.Decision
		if reset {
			ca, leaf := f.CA, f.Leaf
			f.CA, f.Leaf = recoveryChain(t, 43, 90, c.Decision.Seconds)
			check(Unresolved) // valid chain for another leaf key
			f.CA, f.Leaf = recoveryChain(t, 90, 44, c.Decision.Seconds)
			check(Unresolved) // valid chain for another CA key
			f.CA, f.Leaf = recoveryChain(t, 43, 44, c.Decision.Seconds+1)
			check(Unresolved)
			f.CA, f.Leaf = ca, leaf
			// The source CA has expired. Only the replacement chain must be current.
			c.Decision.Seconds = 100 + 31536000
			f.CA, f.Leaf = recoveryChain(t, 43, 44, c.Decision.Seconds)
			check(ReplacementAuthority)
			f.CA, f.Leaf = ca, leaf
		} else {
			c.Decision = statecontrol.UTC{Seconds: 100 + 2592000 - 1, Nanoseconds: 999999999}
			check(ReplacementAuthority)
			c.Decision = statecontrol.UTC{Seconds: 100 + 2592000}
			check(Unresolved)
		}
		c.Decision = originalDecision
		for i := range c.Rewrapped {
			r := &c.Rewrapped[i]
			saved := r.Bytes
			r.Bytes = testEnvelope(t, r.Context, 90)
			check(Unresolved)
			r.Bytes = saved
		}
		if reset {
			for _, value := range []byte{4, 5, 6, 8} {
				f.Signing.Bytes = testEnvelope(t, f.Signing.Context, value)
				check(Unresolved)
			}
			f.Signing.Bytes = testEnvelope(t, f.Signing.Context, 11)
			for i, value := range []byte{34, 33, 35} {
				r := &f.Secrets[i]
				saved := r.Bytes
				r.Bytes = testEnvelope(t, r.Context, value)
				ca, leaf := f.CA, f.Leaf
				if i == 0 {
					f.CA, f.Leaf = recoveryChain(t, value, 44, c.Decision.Seconds)
				}
				if i == 1 {
					f.CA, f.Leaf = recoveryChain(t, 43, value, c.Decision.Seconds)
				}
				check(Unresolved)
				f.CA, f.Leaf = ca, leaf
				r.Bytes = saved
			}
		}
		// A torn proposed ciphertext cannot pass as committed. It also cannot
		// invalidate a confirmed prior image whose records all still open.
		r := c.Rewrapped[0].Bytes
		r[len(r)-1] ^= 1
		check(Unresolved)
		prior := old
		prior.Control.WrappingLifetimes++
		prior.Control.Watermark = c.Decision
		inspectPrior := func() (Image, error) {
			o := Observation{keys, prior.Iterator(), nil}
			if reset {
				return stage.InspectRestorePayloads(o, c, f)
			}
			return stage.InspectRotationPayloads(o, c)
		}
		if got, err := inspectPrior(); got != PriorAuthority || err != nil {
			t.Fatal(got, err)
		}
		c.Decision.Seconds = 100 + 2592000
		prior.Control.Watermark = c.Decision
		if got, err := inspectPrior(); got != Unresolved || err != statecontrol.ErrRejected {
			t.Fatal("expired prior endpoint", got, err)
		}
		c.Decision = originalDecision
		prior.Control.Watermark = c.Decision
		damaged := prior.Credentials[0].Secret.Bytes
		damaged[len(damaged)-1] ^= 1
		stage, keys = planFixture(t, old)
		keys.History[3].Attempts = c.Attempts
		if got, err := inspectPrior(); got != Unresolved || err != statecontrol.ErrRejected {
			t.Fatal(got, err)
		}
	}
}
