// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func encodeFixtureInput(p Purpose, body []byte) ([]byte, error) {
	switch p {
	case IAMSigning, STSSigning:
		return EncodeSigning(p, base64.StdEncoding.EncodeToString(body))
	case TLSCA, TLSLeaf:
		return EncodeTLS(p, body)
	case PaginationHMAC:
		if len(body) == 32 {
			return EncodePagination([32]byte(body))
		}
	}
	return nil, ErrPayload
}

func requireEncodeRejection(t testing.TB, frame []byte, err error) {
	t.Helper()
	if frame != nil || err != ErrPayload || err.Error() != "typed secret payload rejected" {
		t.Fatal("encoder accepted invalid input or leaked output/error")
	}
}

func TestPayloadEncodeSigningInputs(t *testing.T) {
	valid := base64.StdEncoding.EncodeToString(pattern(0, 30))
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for _, p := range []Purpose{IAMSigning, STSSigning} {
		for size := 0; size <= 80; size++ {
			if size != 40 {
				frame, err := EncodeSigning(p, strings.Repeat("Z", size))
				requireEncodeRejection(t, frame, err)
			}
		}
		// Every byte at every character position: all standard alphabet values
		// admit and everything else (including embedded CR/LF/NUL/UTF-8) rejects.
		for pos := range valid {
			for value := 0; value < 256; value++ {
				candidate := []byte(valid)
				candidate[pos] = byte(value)
				frame, err := EncodeSigning(p, string(candidate))
				if !strings.ContainsRune(alphabet, rune(value)) {
					requireEncodeRejection(t, frame, err)
					continue
				}
				body, decodeErr := base64.StdEncoding.Strict().DecodeString(string(candidate))
				if decodeErr != nil || err != nil || !bytes.Equal(frame, payloadFrame(p, body)) {
					t.Fatal("valid standard alphabet input changed or rejected")
				}
			}
		}
		for _, input := range []string{
			strings.Repeat("A", 40), valid + "=", valid[:39] + "=",
			valid + "\r\n", valid[:20] + "\r\n" + valid[20:],
			strings.Repeat("_", 40), strings.Repeat("-", 40), "synthetic signing input canary",
		} {
			frame, err := EncodeSigning(p, input)
			requireEncodeRejection(t, frame, err)
		}
		// '+' and '/' are valid, including bodies with no zero octets. Each
		// single nonzero raw byte must also remain admissible.
		for _, input := range []string{strings.Repeat("+", 40), strings.Repeat("/", 40)} {
			frame, err := EncodeSigning(p, input)
			if err != nil || len(frame) != 46 {
				t.Fatal("valid standard-only signing fixture rejected")
			}
		}
		for pos := 0; pos < 30; pos++ {
			body := make([]byte, 30)
			body[pos] = 1
			frame, err := EncodeSigning(p, base64.StdEncoding.EncodeToString(body))
			if err != nil || !bytes.Equal(frame, payloadFrame(p, body)) {
				t.Fatal("nonzero signing material rejected")
			}
		}
	}
}

func TestPayloadEncodeTLSInputs(t *testing.T) {
	// Distinct public arithmetic fixtures guard against accepting only the
	// scalar-one golden. No generated private material is stored or printed.
	for _, raw := range [][]byte{pattern(1, 32), pattern(27, 32)} {
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		if err != nil {
			t.Fatal("alternate arithmetic fixture failed")
		}
		body := payloadDER(t, key)
		for _, p := range []Purpose{TLSCA, TLSLeaf} {
			frame, err := EncodeTLS(p, body)
			c := fixtureContext()
			c.Purpose = p
			if err != nil || !bytes.Equal(frame, payloadFrame(p, body)) {
				t.Fatal("alternate canonical TLS input rejected")
			}
			opened, err := mustRing(t).OpenTLS(sealedPayload(t, frame, c), c)
			if err != nil || !opened.Equal(key) {
				t.Fatal("alternate TLS round trip changed key meaning")
			}
		}
	}
	cases := invalidPayloadTLS(t)
	canonical := payloadFixtureBody(t, TLSCA)
	for size := 0; size < len(canonical); size++ {
		cases[fmt.Sprintf("truncated-%d", size)] = bytes.Clone(canonical[:size])
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			original := bytes.Clone(input)
			for _, p := range []Purpose{TLSCA, TLSLeaf} {
				frame, err := EncodeTLS(p, input)
				requireEncodeRejection(t, frame, err)
				if !bytes.Equal(input, original) {
					t.Fatal("rejected TLS input mutated")
				}
			}
		})
	}
}

func TestPayloadEncodePurposesAndPagination(t *testing.T) {
	for value := 0; value < 256; value++ {
		p := Purpose(value)
		signing, signErr := EncodeSigning(p, base64.StdEncoding.EncodeToString(pattern(0, 30)))
		if p == IAMSigning || p == STSSigning {
			if signErr != nil || signing[10] != byte(p) {
				t.Fatal("signing purpose positive control failed")
			}
		} else {
			requireEncodeRejection(t, signing, signErr)
		}
		tls, tlsErr := EncodeTLS(p, payloadFixtureBody(t, TLSCA))
		if p == TLSCA || p == TLSLeaf {
			if tlsErr != nil || tls[10] != byte(p) {
				t.Fatal("TLS purpose positive control failed")
			}
		} else {
			requireEncodeRejection(t, tls, tlsErr)
		}
	}
	frame, err := EncodePagination([32]byte{})
	requireEncodeRejection(t, frame, err)
	for pos := 0; pos < 32; pos++ {
		var key [32]byte
		key[pos] = 1
		frame, err = EncodePagination(key)
		if err != nil || !bytes.Equal(frame, payloadFrame(PaginationHMAC, key[:])) {
			t.Fatal("nonzero pagination material changed or rejected")
		}
	}
}

func TestPayloadEncodeDetachedRoundTrips(t *testing.T) {
	ring := mustRing(t)
	for p := IAMSigning; p <= PaginationHMAC; p++ {
		body := payloadFixtureBody(t, p)
		original := bytes.Clone(body)
		encoded, err := encodeFixtureInput(p, body)
		if err != nil || !bytes.Equal(encoded, payloadFrame(p, original)) {
			t.Fatal("encoder positive control failed")
		}
		body[0] ^= 1
		if !bytes.Equal(encoded, payloadFrame(p, original)) {
			t.Fatal("encoder output aliases caller input")
		}
		c := fixtureContext()
		c.Purpose = p
		opened, err := typedResult(t, ring, sealedPayload(t, encoded, c), c)
		if err != nil || !bytes.Equal(opened, original) {
			t.Fatal("authenticated round trip changed input meaning")
		}
		encoded[0] ^= 1
		encoded[len(encoded)-1] ^= 1
		again, err := encodeFixtureInput(p, original)
		if err != nil || !bytes.Equal(again, payloadFrame(p, original)) {
			t.Fatal("caller mutation changed repeated encoding")
		}
		if !bytes.Equal(body, append([]byte{original[0] ^ 1}, original[1:]...)) {
			t.Fatal("encoder or reader mutated caller material")
		}
	}
}
