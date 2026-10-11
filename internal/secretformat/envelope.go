// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

const (
	headerBytes       = 32
	MaxPlaintextBytes = 16384
	minEnvelopeBytes  = headerBytes + 28 + 1
	MaxEnvelopeBytes  = headerBytes + 28 + MaxPlaintextBytes
)

var ErrEnvelope = errors.New("secret envelope rejected")

type Purpose byte

const (
	IAMSigning Purpose = iota + 1
	STSSigning
	TLSCA
	TLSLeaf
	PaginationHMAC
)

// Context must come from the admitted environment and authoritative locked row,
// never from the envelope. Open preserves the opaque-byte boundary; OpenSigning,
// OpenTLS and OpenPagination additionally enforce the admitted payload codec.
type Context struct {
	Environment ID
	Account     string
	Record      ID
	WrappingKey ID
	Purpose     Purpose
}

func (c Context) valid() bool {
	if c.Environment == (ID{}) || c.Record == (ID{}) || c.WrappingKey == (ID{}) || c.Purpose < IAMSigning || c.Purpose > PaginationHMAC || len(c.Account) != 12 {
		return false
	}
	for i := range c.Account {
		if c.Account[i] < '0' || c.Account[i] > '9' {
			return false
		}
	}
	return true
}

// Open authenticates a bounded v1 envelope and returns fresh plaintext only on
// success. There is deliberately no Seal API before durable counter admission.
func (r *KeyRing) Open(envelope []byte, expected Context) ([]byte, error) {
	if !expected.valid() || len(envelope) < minEnvelopeBytes || len(envelope) > MaxEnvelopeBytes {
		return nil, ErrEnvelope
	}
	h := envelope[:headerBytes]
	if !bytes.Equal(h[:8], []byte("AERVSEC\x00")) || binary.BigEndian.Uint16(h[8:10]) != 1 || h[10] != 1 || h[11] != byte(expected.Purpose) || !bytes.Equal(h[12:28], expected.WrappingKey[:]) || int64(binary.BigEndian.Uint32(h[28:32])) != int64(len(envelope)-headerBytes) {
		return nil, ErrEnvelope
	}
	if r == nil {
		return nil, ErrEnvelope
	}
	material, ok := r.keys[expected.WrappingKey]
	if !ok {
		return nil, ErrEnvelope
	}
	block, err := aes.NewCipher(material[:])
	if err != nil {
		return nil, ErrEnvelope
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrEnvelope
	}
	var aad [98]byte
	copy(aad[:22], "aervium/secret-aad/v1\x00")
	copy(aad[22:54], h)
	copy(aad[54:70], expected.Environment[:])
	copy(aad[70:82], expected.Account)
	copy(aad[82:98], expected.Record[:])
	plain, err := aead.Open(nil, nil, envelope[headerBytes:], aad[:])
	if err != nil {
		return nil, ErrEnvelope
	}
	return plain, nil
}
