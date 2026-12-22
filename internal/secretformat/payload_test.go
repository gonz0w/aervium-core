// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"testing"
)

// Independent framing oracle with public arithmetic fixtures only. Product
// encoders exist; sealing remains test-only until durable reservation admission.
func payloadFrame(p Purpose, body []byte) []byte {
	h := make([]byte, 16)
	copy(h, "AERVPAY\x00")
	binary.BigEndian.PutUint16(h[8:10], 1)
	h[10] = byte(p)
	binary.BigEndian.PutUint32(h[12:16], uint32(len(body)))
	return append(h, body...)
}

func payloadECKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	raw := make([]byte, (curve.Params().N.BitLen()+7)/8)
	raw[len(raw)-1] = 1
	key, err := ecdsa.ParseRawPrivateKey(curve, raw)
	if err != nil {
		panic("synthetic key fixture failed")
	}
	return key
}

func payloadDER(t testing.TB, key any) []byte {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("synthetic DER generation failed")
	}
	return b
}

func payloadFixtureBody(t testing.TB, p Purpose) []byte {
	t.Helper()
	switch p {
	case IAMSigning, STSSigning:
		return pattern(0, 30)
	case TLSCA, TLSLeaf:
		return payloadDER(t, payloadECKey(elliptic.P256()))
	case PaginationHMAC:
		return pattern(0, 32)
	}
	t.Fatal("invalid fixture purpose")
	return nil
}

func payloadFixtureHeader(size int, c Context) ([]byte, []byte) {
	h := make([]byte, 32)
	copy(h, "AERVSEC\x00")
	binary.BigEndian.PutUint16(h[8:10], 1)
	h[10], h[11] = 1, byte(c.Purpose)
	copy(h[12:28], c.WrappingKey[:])
	binary.BigEndian.PutUint32(h[28:32], uint32(size+28))
	aad := append([]byte("aervium/secret-aad/v1\x00"), h...)
	aad = append(aad, c.Environment[:]...)
	aad = append(aad, c.Account...)
	aad = append(aad, c.Record[:]...)
	return h, aad
}

func sealedPayload(t testing.TB, plain []byte, c Context) []byte {
	t.Helper()
	h, aad := payloadFixtureHeader(len(plain), c)
	nonce := pattern(80, 12)
	payload := append(bytes.Clone(nonce), fixtureAEAD(t, false, 0).Seal(nil, nonce, plain, aad)...)
	return append(h, payload...)
}

func typedResult(t testing.TB, ring *KeyRing, e []byte, c Context) ([]byte, error) {
	t.Helper()
	switch c.Purpose {
	case IAMSigning, STSSigning:
		value, err := ring.OpenSigning(e, c)
		if err != nil {
			if value != "" {
				t.Fatal("partial signing output")
			}
			return nil, err
		}
		b, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(value) != 40 || base64.StdEncoding.EncodeToString(b) != value {
			t.Fatal("noncanonical signing result")
		}
		return b, nil
	case TLSCA, TLSLeaf:
		value, err := ring.OpenTLS(e, c)
		if err != nil {
			if value != nil {
				t.Fatal("partial TLS output")
			}
			return nil, err
		}
		return payloadDER(t, value), nil
	case PaginationHMAC:
		value, err := ring.OpenPagination(e, c)
		if err != nil {
			if value != ([32]byte{}) {
				t.Fatal("partial pagination output")
			}
			return nil, err
		}
		return value[:], nil
	}
	t.Fatal("unsupported test context")
	return nil, ErrPayload
}

func requireTypedRejection(t testing.TB, ring *KeyRing, e []byte, c Context) {
	t.Helper()
	b, err := typedResult(t, ring, e, c)
	if b != nil || err != ErrPayload || err.Error() != "typed secret payload rejected" {
		t.Fatal("invalid typed payload admitted or error/output leaked")
	}
}

func TestPayloadAdmittedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/secret-payload-vectors-v1.json")
	if err != nil {
		t.Fatal("admitted payload receipt unavailable")
	}
	var receipt struct {
		Vectors []struct {
			Purpose    Purpose `json:"purpose"`
			BodyBytes  int     `json:"body_bytes"`
			FrameBytes int     `json:"frame_bytes"`
			Header     string  `json:"header_hex"`
			BodySHA    string  `json:"body_sha256"`
			FrameSHA   string  `json:"frame_sha256"`
		} `json:"vectors"`
	}
	if json.Unmarshal(raw, &receipt) != nil || len(receipt.Vectors) != 5 {
		t.Fatal("invalid payload receipt")
	}
	ring := mustRing(t)
	for index, v := range receipt.Vectors {
		if v.Purpose != Purpose(index+1) {
			t.Fatal("missing/distorted golden inventory")
		}
		t.Run(fmt.Sprintf("purpose-%d", v.Purpose), func(t *testing.T) {
			body := payloadFixtureBody(t, v.Purpose)
			frame := payloadFrame(v.Purpose, body)
			bodyHash, frameHash := sha256.Sum256(body), sha256.Sum256(frame)
			if len(body) != v.BodyBytes || len(frame) != v.FrameBytes || hex.EncodeToString(frame[:16]) != v.Header || hex.EncodeToString(bodyHash[:]) != v.BodySHA || hex.EncodeToString(frameHash[:]) != v.FrameSHA {
				t.Fatal("admitted golden reconstruction mismatch")
			}
			encoded, err := encodeFixtureInput(v.Purpose, body)
			if err != nil || !bytes.Equal(encoded, frame) {
				t.Fatal("encoder differs from admitted golden")
			}
			c := fixtureContext()
			c.Purpose = v.Purpose
			e := sealedPayload(t, frame, c)
			original := bytes.Clone(e)
			got, err := typedResult(t, ring, e, c)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatal("typed golden open failed")
			}
			got[0] ^= 1
			again, err := typedResult(t, ring, e, c)
			if err != nil || !bytes.Equal(again, body) || !bytes.Equal(e, original) {
				t.Fatal("typed output aliases input or state")
			}
			// A mutation of a returned private key cannot mutate retained state.
			if v.Purpose == TLSCA || v.Purpose == TLSLeaf {
				key, err := ring.OpenTLS(e, c)
				if err != nil {
					t.Fatal("TLS detachment control failed")
				}
				*key = *payloadECKey(elliptic.P384())
				got, err = typedResult(t, ring, e, c)
				if err != nil || !bytes.Equal(got, body) {
					t.Fatal("TLS result mutates future opens")
				}
			}
			if v.Purpose == IAMSigning || v.Purpose == STSSigning {
				text, err := ring.OpenSigning(e, c)
				if err != nil || text != base64.StdEncoding.EncodeToString(body) || text == string(body) {
					t.Fatal("raw material used as SigV4 string")
				}
			}
		})
	}
}

func TestPayloadAuthenticatedMalformedFrames(t *testing.T) {
	ring := mustRing(t)
	for p := IAMSigning; p <= PaginationHMAC; p++ {
		frame := payloadFrame(p, payloadFixtureBody(t, p))
		c := fixtureContext()
		c.Purpose = p
		t.Run(fmt.Sprintf("purpose-%d", p), func(t *testing.T) {
			check := func(plain []byte) {
				e := sealedPayload(t, plain, c)
				if _, err := ring.Open(e, c); len(plain) > 0 && len(plain) <= MaxPlaintextBytes && err != nil {
					t.Fatal("invalid-frame AEAD positive control failed")
				}
				requireTypedRejection(t, ring, e, c)
			}
			for n := 0; n < len(frame); n++ {
				check(frame[:n])
			}
			check(append(bytes.Clone(frame), 0))
			for _, offset := range []int{0, 7, 8, 9, 10, 11, 12, 13, 14, 15} {
				bad := bytes.Clone(frame)
				bad[offset] ^= 1
				check(bad)
			}
			bad := bytes.Clone(frame)
			binary.BigEndian.PutUint32(bad[12:16], ^uint32(0))
			check(bad)
			check(payloadFrame(p, pattern(0, 4097)))
			check(payloadFrame(p, pattern(0, MaxPlaintextBytes-16)))
			for value := 0; value < 256; value++ {
				if value == int(p) {
					continue
				}
				bad := bytes.Clone(frame)
				bad[10] = byte(value)
				check(bad)
			}
		})
	}
}

func TestPayloadSigningAndHMACBodies(t *testing.T) {
	ring := mustRing(t)
	for _, p := range []Purpose{IAMSigning, STSSigning, PaginationHMAC} {
		c := fixtureContext()
		c.Purpose = p
		size := 30
		if p == PaginationHMAC {
			size = 32
		}
		for _, body := range [][]byte{make([]byte, size), pattern(0, size-1), pattern(0, size+1), []byte(base64.StdEncoding.EncodeToString(pattern(0, size))), []byte("synthetic signing canary\r\n")} {
			requireTypedRejection(t, ring, sealedPayload(t, payloadFrame(p, body), c), c)
		}
	}
}

func invalidPayloadTLS(t testing.TB) map[string][]byte {
	t.Helper()
	canonical := payloadFixtureBody(t, TLSCA)
	scalar := make([]byte, 32)
	scalar[31] = 1
	pos := bytes.Index(canonical, scalar)
	if pos < 0 {
		t.Fatal("synthetic scalar location failed")
	}
	zero := bytes.Clone(canonical)
	clear(zero[pos : pos+32])
	order := bytes.Clone(canonical)
	elliptic.P256().Params().N.FillBytes(order[pos : pos+32])
	point := bytes.Clone(canonical)
	point[len(point)-1] ^= 1
	attributes := append(bytes.Clone(canonical), 0xa0, 0)
	attributes[2] += 2
	version := bytes.Clone(canonical)
	version[5] = 1
	sec1, err := x509.MarshalECPrivateKey(payloadECKey(elliptic.P256()))
	if err != nil {
		t.Fatal("SEC1 fixture failed")
	}
	// A structurally valid unsupported algorithm wraps deliberately invalid
	// private bytes. Type filtering must reject before another key parser runs.
	rsaWrapper, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue}, []byte("synthetic unsupported-key canary")})
	if err != nil {
		t.Fatal("algorithm fixture failed")
	}
	var wrapper struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(canonical, &wrapper); err != nil {
		t.Fatal("canonical wrapper fixture failed")
	}
	var inner struct {
		Version    int
		PrivateKey []byte
		NamedCurve asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
	}
	if _, err := asn1.Unmarshal(wrapper.PrivateKey, &inner); err != nil {
		t.Fatal("canonical inner fixture failed")
	}
	variant := func(private []byte, public asn1.BitString) []byte {
		i := inner
		i.PrivateKey = private
		i.PublicKey = public
		b, err := asn1.Marshal(i)
		if err != nil {
			t.Fatal("inner alias fixture failed")
		}
		w := wrapper
		w.PrivateKey = b
		b, err = asn1.Marshal(w)
		if err != nil {
			t.Fatal("wrapper alias fixture failed")
		}
		return b
	}
	return map[string][]byte{
		"nil": nil, "empty": {},
		"zero-scalar": zero, "scalar-order": order, "changed-point": point,
		"missing-point":       variant(inner.PrivateKey, asn1.BitString{}),
		"scalar-short-alias":  variant([]byte{1}, inner.PublicKey),
		"scalar-padded-alias": variant(append([]byte{0}, inner.PrivateKey...), inner.PublicKey),
		"attributes":          attributes, "pkcs8-version": version, "SEC1": sec1, "RSA": rsaWrapper,
		"P384":     payloadDER(t, payloadECKey(elliptic.P384())),
		"Ed25519":  payloadDER(t, ed25519.NewKeyFromSeed(pattern(0, 32))),
		"trailing": append(bytes.Clone(canonical), 0), "trailing-value": append(bytes.Clone(canonical), 0x05, 0),
		"PEM":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: canonical}),
		"garbage": pattern(0, 138), "DER-limit": pattern(0, 4096), "DER-over-limit": pattern(0, 4097),
	}
}

func TestPayloadCanonicalTLS(t *testing.T) {
	ring := mustRing(t)
	for name, body := range invalidPayloadTLS(t) {
		t.Run(name, func(t *testing.T) {
			for _, p := range []Purpose{TLSCA, TLSLeaf} {
				c := fixtureContext()
				c.Purpose = p
				requireTypedRejection(t, ring, sealedPayload(t, payloadFrame(p, body), c), c)
			}
		})
	}
}

func TestPayloadEnvelopeAndContextBinding(t *testing.T) {
	ring := mustRing(t)
	for p := IAMSigning; p <= PaginationHMAC; p++ {
		plain := payloadFrame(p, payloadFixtureBody(t, p))
		c := fixtureContext()
		c.Purpose = p
		e := sealedPayload(t, plain, c)
		for q := IAMSigning; q <= PaginationHMAC; q++ {
			if q == p {
				continue
			}
			other := c
			other.Purpose = q
			requireTypedRejection(t, ring, sealedPayload(t, plain, other), other)
		}
		for _, field := range []string{"environment", "account", "record", "wrapping", "zero-environment", "zero-record", "zero-key", "bad-account"} {
			bad := c
			switch field {
			case "environment":
				bad.Environment[0] ^= 1
			case "account":
				bad.Account = "000000000002"
			case "record":
				bad.Record[0] ^= 1
			case "wrapping":
				bad.WrappingKey[0] ^= 1
			case "zero-environment":
				bad.Environment = ID{}
			case "zero-record":
				bad.Record = ID{}
			case "zero-key":
				bad.WrappingKey = ID{}
			case "bad-account":
				bad.Account = "invalid"
			}
			requireTypedRejection(t, ring, e, bad)
		}
		for _, offset := range []int{0, 8, 10, 11, 12, 28, 32, 43, 44, len(e) - 1} {
			bad := bytes.Clone(e)
			bad[offset] ^= 1
			requireTypedRejection(t, ring, bad, c)
		}
		requireTypedRejection(t, ring, e[:len(e)-1], c)
		requireTypedRejection(t, ring, append(bytes.Clone(e), 0), c)
		requireTypedRejection(t, nil, e, c)
		wrong, err := ParseKeyRing([]byte(fixtureRing(fixtureEntry(48, 1))))
		if err != nil {
			t.Fatal("wrong-key fixture failed")
		}
		requireTypedRejection(t, wrong, e, c)
	}
}

func TestPayloadWrongReaderAndPurpose(t *testing.T) {
	ring := mustRing(t)
	for value := 0; value < 256; value++ {
		p := Purpose(value)
		c := fixtureContext()
		c.Purpose = p
		e := sealedPayload(t, payloadFrame(p, pattern(0, 30)), c)
		if p != IAMSigning && p != STSSigning {
			s, err := ring.OpenSigning(e, c)
			if s != "" || err != ErrPayload {
				t.Fatal("wrong signing purpose admitted")
			}
		}
		if p != TLSCA && p != TLSLeaf {
			key, err := ring.OpenTLS(e, c)
			if key != nil || err != ErrPayload {
				t.Fatal("wrong TLS purpose admitted")
			}
		}
		if p != PaginationHMAC {
			key, err := ring.OpenPagination(e, c)
			if key != ([32]byte{}) || err != ErrPayload {
				t.Fatal("wrong HMAC purpose admitted")
			}
		}
	}
}

func TestPayloadOpaqueEnvelopeVectors(t *testing.T) {
	ring := mustRing(t)
	for _, v := range loadReceipt(t).Vectors {
		e, _ := vectorBytes(t, v)
		c := fixtureContext()
		c.Purpose = v.Purpose
		if _, err := ring.Open(e, c); err != nil {
			t.Fatal("historical opaque envelope positive control failed")
		}
		requireTypedRejection(t, ring, e, c)
	}
}

func FuzzTypedPayload(f *testing.F) {
	for p := IAMSigning; p <= PaginationHMAC; p++ {
		f.Add(payloadFrame(p, payloadFixtureBody(f, p)), byte(p-1))
		f.Add(payloadFixtureBody(f, p), byte(p-1))
		if p == IAMSigning || p == STSSigning {
			f.Add([]byte(base64.StdEncoding.EncodeToString(payloadFixtureBody(f, p))), byte(p-1))
		}
	}
	f.Add([]byte{}, byte(0))
	f.Add([]byte("synthetic payload canary"), byte(TLSCA))
	ring := mustRing(f)
	f.Fuzz(func(t *testing.T, plain []byte, value byte) {
		if len(plain) > MaxPlaintextBytes {
			return
		}
		original := bytes.Clone(plain)
		p := Purpose(1 + int(value)%5)
		c := fixtureContext()
		c.Purpose = p
		// The same bounded bytes also exercise each encoder's input boundary.
		// Compare success to the independent framing oracle, and open the
		// resulting authenticated fixture to prove input meaning is retained.
		var encoded, body []byte
		var encodeErr error
		switch p {
		case IAMSigning, STSSigning:
			encoded, encodeErr = EncodeSigning(p, string(plain))
			body, _ = base64.StdEncoding.Strict().DecodeString(string(plain))
		case TLSCA, TLSLeaf:
			encoded, encodeErr = EncodeTLS(p, plain)
			body = plain
		case PaginationHMAC:
			if len(plain) == 32 {
				encoded, encodeErr = EncodePagination([32]byte(plain))
				body = plain
			} else {
				encodeErr = ErrPayload
			}
		}
		if encodeErr != nil {
			if encoded != nil || encodeErr != ErrPayload {
				t.Fatal("encoder rejection leaks output/error")
			}
		} else {
			if !bytes.Equal(encoded, payloadFrame(p, body)) {
				t.Fatal("encoder changes canonical bytes or purpose")
			}
			opened, err := typedResult(t, ring, sealedPayload(t, encoded, c), c)
			if err != nil || !bytes.Equal(opened, body) {
				t.Fatal("encoder/reader changes input meaning")
			}
		}
		e := sealedPayload(t, plain, c)
		result, err := typedResult(t, ring, e, c)
		if err != nil {
			if err != ErrPayload || result != nil {
				t.Fatal("fuzz rejection leaks output/error")
			}
		} else {
			// Reconstruct the exact admitted frame from the typed result. An
			// accepted frame must preserve canonical bytes and expected purpose.
			if !bytes.Equal(payloadFrame(p, result), plain) {
				t.Fatal("accepted noncanonical payload")
			}
			reencoded, err := encodeFixtureInput(p, result)
			if err != nil || !bytes.Equal(reencoded, plain) {
				t.Fatal("accepted payload cannot round trip through encoder")
			}
			// The same accepted plaintext under every other authenticated outer
			// purpose must reject; a valid AEAD tag cannot override its type.
			for q := IAMSigning; q <= PaginationHMAC; q++ {
				if q == p {
					continue
				}
				other := c
				other.Purpose = q
				requireTypedRejection(t, ring, sealedPayload(t, plain, other), other)
			}
			bad := bytes.Clone(e)
			bad[len(bad)-1] ^= 1
			requireTypedRejection(t, ring, bad, c)
			wrong := c
			wrong.Record[0] ^= 1
			requireTypedRejection(t, ring, e, wrong)
			if p == TLSCA || p == TLSLeaf {
				key, err := ring.OpenTLS(e, c)
				if err != nil || key.Curve != elliptic.P256() {
					t.Fatal("accepted invalid TLS key")
				}
				raw, err := key.Bytes()
				if err != nil || len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) {
					t.Fatal("accepted invalid TLS scalar")
				}
			}
		}
		if !bytes.Equal(plain, original) {
			t.Fatal("payload input mutated")
		}
	})
}
