// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

const (
	payloadHeaderBytes = 16
	maxPayloadBytes    = payloadHeaderBytes + 4096
)

var ErrPayload = errors.New("typed secret payload rejected")

// EncodeSigning converts an admitted canonical 40-character SigV4 secret to an
// IAM or STS plaintext payload. It does not encrypt or admit durable writes.
func EncodeSigning(p Purpose, secret string) ([]byte, error) {
	if (p != IAMSigning && p != STSSigning) || len(secret) != 40 {
		return nil, ErrPayload
	}
	for i := range secret {
		c := secret[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/') {
			return nil, ErrPayload
		}
	}
	body, err := base64.StdEncoding.Strict().DecodeString(secret)
	if err != nil {
		return nil, ErrPayload
	}
	canonical, err := signingBody(body)
	if err != nil || canonical != secret {
		return nil, ErrPayload
	}
	return encodePayload(p, body)
}

// EncodeTLS copies an already canonical P-256 PKCS #8 DER key into a CA or leaf
// plaintext payload. It rejects aliases rather than normalizing them. Key
// encoding alone admits no certificate, lifetime, listener or durable write.
func EncodeTLS(p Purpose, privateDER []byte) ([]byte, error) {
	if p != TLSCA && p != TLSLeaf {
		return nil, ErrPayload
	}
	if _, err := tlsBody(privateDER); err != nil {
		return nil, ErrPayload
	}
	return encodePayload(p, privateDER)
}

// EncodePagination copies a nonzero HMAC key into a plaintext payload. This
// supplies no cursor authority, randomness, encryption or reservation admission.
func EncodePagination(key [32]byte) ([]byte, error) {
	if key == ([32]byte{}) {
		return nil, ErrPayload
	}
	return encodePayload(PaginationHMAC, key[:])
}

func encodePayload(p Purpose, body []byte) ([]byte, error) {
	bodyBytes := len(body)
	if bodyBytes < 1 || bodyBytes > 4096 {
		return nil, ErrPayload
	}
	frame := make([]byte, payloadHeaderBytes+bodyBytes)
	copy(frame, "AERVPAY\x00")
	binary.BigEndian.PutUint16(frame[8:10], 1)
	frame[10] = byte(p)
	binary.BigEndian.PutUint32(frame[12:16], uint32(bodyBytes))
	copy(frame[payloadHeaderBytes:], body)
	return frame, nil
}

// OpenSigning authenticates the envelope before decoding an IAM or STS signing
// payload. The result is the canonical 40-character SigV4 secret, not raw key
// bytes. Expected context must come from admitted authoritative state.
func (r *KeyRing) OpenSigning(envelope []byte, expected Context) (string, error) {
	if expected.Purpose != IAMSigning && expected.Purpose != STSSigning {
		return "", ErrPayload
	}
	body, err := r.openPayload(envelope, expected)
	if err != nil {
		return "", ErrPayload
	}
	return signingBody(body)
}

// OpenTLS authenticates and decodes a canonical P-256 PKCS #8 private key. This
// does not admit certificates, their bindings/lifetimes or a TLS listener. The
// caller must keep the returned private material out of logs and diagnostics.
func (r *KeyRing) OpenTLS(envelope []byte, expected Context) (*ecdsa.PrivateKey, error) {
	if expected.Purpose != TLSCA && expected.Purpose != TLSLeaf {
		return nil, ErrPayload
	}
	body, err := r.openPayload(envelope, expected)
	if err != nil {
		return nil, ErrPayload
	}
	return tlsBody(body)
}

// OpenPagination authenticates and returns a detached pagination HMAC key.
// It does not implement durable cursor state, restore or reservation admission.
func (r *KeyRing) OpenPagination(envelope []byte, expected Context) ([32]byte, error) {
	if expected.Purpose != PaginationHMAC {
		return [32]byte{}, ErrPayload
	}
	body, err := r.openPayload(envelope, expected)
	if err != nil {
		return [32]byte{}, ErrPayload
	}
	return paginationBody(body)
}

func (r *KeyRing) openPayload(envelope []byte, expected Context) ([]byte, error) {
	plain, err := r.Open(envelope, expected)
	if err != nil {
		return nil, ErrPayload
	}
	return payloadBody(plain, expected.Purpose)
}

func payloadBody(plain []byte, expected Purpose) ([]byte, error) {
	if len(plain) < 46 || len(plain) > maxPayloadBytes || expected < IAMSigning || expected > PaginationHMAC {
		return nil, ErrPayload
	}
	h := plain[:payloadHeaderBytes]
	if !bytes.Equal(h[:8], []byte("AERVPAY\x00")) || binary.BigEndian.Uint16(h[8:10]) != 1 || h[10] != byte(expected) || h[11] != 0 || int64(binary.BigEndian.Uint32(h[12:16])) != int64(len(plain)-payloadHeaderBytes) {
		return nil, ErrPayload
	}
	return plain[payloadHeaderBytes:], nil
}

func signingBody(body []byte) (string, error) {
	if len(body) != 30 || bytes.Equal(body, make([]byte, 30)) {
		return "", ErrPayload
	}
	return base64.StdEncoding.EncodeToString(body), nil
}

func paginationBody(body []byte) ([32]byte, error) {
	var key [32]byte
	if len(body) != len(key) || bytes.Equal(body, key[:]) {
		return key, ErrPayload
	}
	copy(key[:], body)
	return key, nil
}

func tlsBody(body []byte) (*ecdsa.PrivateKey, error) {
	if len(body) == 0 || len(body) > 4096 {
		return nil, ErrPayload
	}
	// Inspect only the bounded PKCS #8 wrapper before invoking a key parser.
	// In particular, an unsupported RSA body must not trigger RSA precomputation.
	var wrapper struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	rest, err := asn1.Unmarshal(body, &wrapper)
	if err != nil || len(rest) != 0 || wrapper.Version != 0 || !wrapper.Algorithm.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}) || !bytes.Equal(wrapper.Algorithm.Parameters.FullBytes, []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7}) {
		return nil, ErrPayload
	}
	value, err := x509.ParsePKCS8PrivateKey(body)
	if err != nil {
		return nil, ErrPayload
	}
	key, ok := value.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrPayload
	}
	// Bytes checks reduced nonzero scalar and valid public-point encoding;
	// reconstruction independently binds that public point to the scalar.
	raw, err := key.Bytes()
	if err != nil {
		return nil, ErrPayload
	}
	derived, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil || !key.Equal(derived) {
		return nil, ErrPayload
	}
	canonical, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil || !bytes.Equal(body, canonical) {
		return nil, ErrPayload
	}
	return key, nil
}
