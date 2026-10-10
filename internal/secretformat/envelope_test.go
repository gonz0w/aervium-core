// SPDX-License-Identifier: BSD-3-Clause
package secretformat

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type formatVector struct {
	ID             string  `json:"id"`
	Purpose        Purpose `json:"purpose"`
	Recipe         string  `json:"plaintext_recipe"`
	PlaintextBytes int     `json:"plaintext_bytes"`
	Nonce          string  `json:"nonce_hex"`
	Header         string  `json:"header_hex"`
	AAD            string  `json:"aad_hex"`
	Payload        string  `json:"payload_hex"`
	Envelope       string  `json:"envelope_hex"`
	PayloadSHA     string  `json:"payload_sha256"`
	EnvelopeSHA    string  `json:"envelope_sha256"`
	Tag            string  `json:"tag_hex"`
}

type formatReceipt struct {
	Vectors []formatVector `json:"vectors"`
	Writer  struct {
		Bytes int    `json:"canonical_keyring_bytes"`
		SHA   string `json:"canonical_keyring_sha256"`
	} `json:"canonical_keyring_writer_fixture"`
}

func loadReceipt(t testing.TB) formatReceipt {
	t.Helper()
	// One authoritative admitted receipt, rather than a second set of goldens.
	raw, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/key-envelope-vectors-v1.json")
	if err != nil {
		t.Fatal("approved receipt unavailable")
	}
	var receipt formatReceipt
	if json.Unmarshal(raw, &receipt) != nil || len(receipt.Vectors) != 7 {
		t.Fatal("invalid approved receipt")
	}
	return receipt
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal("invalid fixture hex")
	}
	return b
}

func fixtureAEAD(t testing.TB, randomNonce bool, firstMaterial int) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(pattern(firstMaterial, 32))
	if err != nil {
		t.Fatal("fixture cipher failed")
	}
	var aead cipher.AEAD
	if randomNonce {
		aead, err = cipher.NewGCMWithRandomNonce(block)
	} else {
		aead, err = cipher.NewGCM(block)
	}
	if err != nil {
		t.Fatal("fixture AEAD failed")
	}
	return aead
}

func vectorBytes(t testing.TB, v formatVector) ([]byte, []byte) {
	t.Helper()
	var plain []byte
	switch {
	case strings.HasPrefix(v.Recipe, "ascii:"):
		plain = []byte(strings.TrimPrefix(v.Recipe, "ascii:"))
	case v.Recipe == "repeat-byte:41:1" || v.Recipe == "repeat-byte:41:16384":
		plain = bytes.Repeat([]byte{0x41}, v.PlaintextBytes)
	default:
		t.Fatal("unknown fixture recipe")
	}
	if len(plain) != v.PlaintextBytes {
		t.Fatal("fixture plaintext size mismatch")
	}
	var envelope []byte
	if v.Envelope != "" {
		envelope = unhex(t, v.Envelope)
	} else {
		// Only the large golden is reconstructed with the receipt's fixed nonce.
		// This helper lives solely in tests and never supplies production entropy.
		nonce := unhex(t, v.Nonce)
		payload := append(bytes.Clone(nonce), fixtureAEAD(t, false, 0).Seal(nil, nonce, plain, unhex(t, v.AAD))...)
		envelope = append(unhex(t, v.Header), payload...)
	}
	header := envelope[:32]
	payload := envelope[32:]
	hash := sha256.Sum256(envelope)
	payloadHash := sha256.Sum256(payload)
	if !bytes.Equal(header, unhex(t, v.Header)) || hex.EncodeToString(hash[:]) != v.EnvelopeSHA || hex.EncodeToString(payloadHash[:]) != v.PayloadSHA || !bytes.Equal(payload[len(payload)-16:], unhex(t, v.Tag)) {
		t.Fatal("approved vector reconstruction mismatch")
	}
	if v.Payload != "" && !bytes.Equal(payload, unhex(t, v.Payload)) {
		t.Fatal("approved payload mismatch")
	}
	return envelope, plain
}

func requireRejected(t testing.TB, ring *KeyRing, b []byte, c Context) {
	t.Helper()
	plain, err := ring.Open(b, c)
	if plain != nil || err != ErrEnvelope {
		t.Fatal("invalid envelope/context admitted or plaintext/error leaked")
	}
}

func TestEnvelopeApprovedVectors(t *testing.T) {
	ring := mustRing(t)
	for _, v := range loadReceipt(t).Vectors {
		t.Run(v.ID, func(t *testing.T) {
			envelope, want := vectorBytes(t, v)
			original := bytes.Clone(envelope)
			c := fixtureContext()
			c.Purpose = v.Purpose
			plain, err := ring.Open(envelope, c)
			if err != nil || !bytes.Equal(plain, want) {
				t.Fatal("golden open failed")
			}
			if !bytes.Equal(envelope, original) {
				t.Fatal("Open changed envelope")
			}
			plain[0] ^= 1
			again, err := ring.Open(envelope, c)
			if err != nil || !bytes.Equal(again, want) {
				t.Fatal("Open output aliases input/state")
			}
			for _, offset := range []int{0, 8, 9, 10, 11, 12, 27, 28, 31, 32, 43, 44, len(envelope) - 1} {
				bad := bytes.Clone(envelope)
				bad[offset] ^= 1
				requireRejected(t, ring, bad, c)
			}
			requireRejected(t, ring, envelope[:len(envelope)-1], c)
			requireRejected(t, ring, append(bytes.Clone(envelope), 0), c)
			for _, field := range []string{"environment", "record", "account", "purpose", "wrapping"} {
				wrong := c
				switch field {
				case "environment":
					wrong.Environment[0] ^= 1
				case "record":
					wrong.Record[0] ^= 1
				case "account":
					wrong.Account = "000000000002"
				case "purpose":
					wrong.Purpose = Purpose(1 + int(c.Purpose)%5)
				case "wrapping":
					wrong.WrappingKey[0] ^= 1
				}
				requireRejected(t, ring, envelope, wrong)
			}
			wrongMaterial, err := ParseKeyRing([]byte(fixtureRing(fixtureEntry(48, 1))))
			if err != nil {
				t.Fatal("wrong-material control failed")
			}
			requireRejected(t, wrongMaterial, envelope, c)
			// Random-nonce output is generated only for this synthetic component test.
			fresh := append(unhex(t, v.Header), fixtureAEAD(t, true, 0).Seal(nil, nil, want, unhex(t, v.AAD))...)
			opened, err := ring.Open(fresh, c)
			if err != nil || !bytes.Equal(opened, want) {
				t.Fatal("random-nonce fixture open failed")
			}
		})
	}
}

func TestEnvelopeContextAndKeySelection(t *testing.T) {
	v := loadReceipt(t).Vectors[0]
	envelope, _ := vectorBytes(t, v)
	c := fixtureContext()
	for _, field := range []string{"environment", "record", "wrapping", "account-short", "account-long", "account-letter", "account-unicode", "purpose-zero", "purpose-unknown"} {
		t.Run(field, func(t *testing.T) {
			bad := c
			switch field {
			case "environment":
				bad.Environment = ID{}
			case "record":
				bad.Record = ID{}
			case "wrapping":
				bad.WrappingKey = ID{}
			case "account-short":
				bad.Account = "00000000001"
			case "account-long":
				bad.Account = "0000000000001"
			case "account-letter":
				bad.Account = "00000000000x"
			case "account-unicode":
				bad.Account = "0000000000é"
			case "purpose-zero":
				bad.Purpose = 0
			case "purpose-unknown":
				bad.Purpose = 6
			}
			requireRejected(t, mustRing(t), envelope, bad)
		})
	}
	requireRejected(t, nil, envelope, c)
	requireRejected(t, &KeyRing{}, envelope, c)
	// Matching material under a different ID must never be tried as fallback.
	differentID, err := ParseKeyRing([]byte(fixtureRing(fixtureEntry(64, 0))))
	if err != nil {
		t.Fatal("retained-key control failed")
	}
	requireRejected(t, differentID, envelope, c)
	// The first/sorted key cannot select the active key: decrypt a second-key row.
	c.WrappingKey = ID(patternID(64))
	h := unhex(t, v.Header)
	copy(h[12:28], c.WrappingKey[:])
	second := testEnvelope(t, h, []byte("aervium-format-fixture/v1/purpose-1"), c, 32)
	if plain, err := mustRing(t).Open(second, c); err != nil || len(plain) != 35 {
		t.Fatal("explicit second-key selection failed")
	}
}

func patternID(first int) [16]byte { var id [16]byte; copy(id[:], pattern(first, 16)); return id }

// Independent test-only AAD construction for authenticated malformed envelopes.
func testEnvelope(t testing.TB, h, plain []byte, c Context, firstMaterial int) []byte {
	t.Helper()
	aad := []byte("aervium/secret-aad/v1\x00")
	aad = append(aad, h...)
	aad = append(aad, c.Environment[:]...)
	aad = append(aad, c.Account...)
	aad = append(aad, c.Record[:]...)
	return append(bytes.Clone(h), fixtureAEAD(t, true, firstMaterial).Seal(nil, nil, plain, aad)...)
}

func TestEnvelopeStructuralAdmission(t *testing.T) {
	ring := mustRing(t)
	c := fixtureContext()
	v := loadReceipt(t).Vectors[0]
	envelope, plain := vectorBytes(t, v)
	for n := 0; n < minEnvelopeBytes; n++ {
		requireRejected(t, ring, make([]byte, n), c)
	}
	for n := 0; n < len(envelope); n++ {
		requireRejected(t, ring, envelope[:n], c)
	}
	h := unhex(t, v.Header)
	for _, length := range []uint32{0, 1, 28, 16413, 0xffffffff} {
		bad := bytes.Clone(h)
		binary.BigEndian.PutUint32(bad[28:32], length)
		requireRejected(t, ring, testEnvelope(t, bad, plain, c, 0), c)
	}
	for _, n := range []int{0, MaxPlaintextBytes + 1} {
		bad := bytes.Clone(h)
		binary.BigEndian.PutUint32(bad[28:32], uint32(n+28))
		requireRejected(t, ring, testEnvelope(t, bad, bytes.Repeat([]byte{0x41}, n), c, 0), c)
	}
	// Authenticate bad headers with their exact AAD so structural rejection
	// cannot accidentally be supplied solely by an invalid GCM tag.
	for _, offset := range []int{0, 7, 8, 9, 10, 11, 12, 27} {
		bad := bytes.Clone(h)
		bad[offset] ^= 0x80
		requireRejected(t, ring, testEnvelope(t, bad, plain, c, 0), c)
	}
	for p := 0; p < 256; p++ {
		if p >= 1 && p <= 5 {
			continue
		}
		bad := bytes.Clone(h)
		bad[11] = byte(p)
		badContext := c
		badContext.Purpose = Purpose(p)
		requireRejected(t, ring, testEnvelope(t, bad, plain, badContext, 0), badContext)
	}
	// Valid alternate purpose and retained ID still require a new valid tag.
	bad := bytes.Clone(envelope)
	bad[11] = byte(STSSigning)
	c.Purpose = STSSigning
	requireRejected(t, ring, bad, c)
	c = fixtureContext()
	c.WrappingKey = ID(patternID(64))
	copy(bad[12:28], c.WrappingKey[:])
	bad[11] = byte(c.Purpose)
	requireRejected(t, ring, bad, c)
	// Adjusting the length to match a truncated/appended payload cannot bypass AEAD.
	for _, bad := range [][]byte{bytes.Clone(envelope[:len(envelope)-1]), append(bytes.Clone(envelope), 0)} {
		binary.BigEndian.PutUint32(bad[28:32], uint32(len(bad)-32))
		requireRejected(t, ring, bad, fixtureContext())
	}
}

func FuzzEnvelope(f *testing.F) {
	ring := mustRing(f)
	for _, v := range loadReceipt(f).Vectors {
		b, _ := vectorBytes(f, v)
		f.Add(b, byte(v.Purpose))
	}
	f.Add([]byte("AERVSEC\x00"), byte(0))
	f.Fuzz(func(t *testing.T, b []byte, p byte) {
		c := fixtureContext()
		c.Purpose = Purpose(p)
		plain, err := ring.Open(b, c)
		if err != nil {
			if plain != nil || err != ErrEnvelope {
				t.Fatal("partial output/variable error")
			}
			return
		}
		if len(plain) < 1 || len(plain) > MaxPlaintextBytes || len(b) > MaxEnvelopeBytes {
			t.Fatal("unbounded accepted envelope")
		}
		for _, offset := range []int{32, 44, len(b) - 1} {
			bad := bytes.Clone(b)
			bad[offset] ^= 1
			requireRejected(t, ring, bad, c)
		}
		for _, field := range []string{"environment", "record", "account"} {
			bad := c
			switch field {
			case "environment":
				bad.Environment[0] ^= 1
			case "record":
				bad.Record[0] ^= 1
			case "account":
				bad.Account = "000000000002"
			}
			requireRejected(t, ring, b, bad)
		}
	})
}
