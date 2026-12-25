// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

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
		k, e := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{value}, 32))
		if e != nil {
			t.Fatal(e)
		}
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

func TestRecoveryPayloadInspection(t *testing.T) {
	for _, reset := range []bool{false, true} {
		old, _, _ := stagingFixture(t)
		for i := range old.Credentials {
			r := &old.Credentials[i].Secret
			r.Bytes = testEnvelope(t, r.Context, r.Context.Record[0])
		}
		for i := range old.Endpoint.Secrets {
			r := &old.Endpoint.Secrets[i]
			ctx := secretformat.Context{Environment: r.Binding.Environment, Account: r.Binding.Account, Record: r.RecordID, WrappingKey: r.WrappingKeyID, Purpose: secretformat.Purpose(r.Purpose)}
			r.Envelope = testEnvelope(t, ctx, ctx.Record[0])
		}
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
				check(Unresolved)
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
		damaged := prior.Credentials[0].Secret.Bytes
		damaged[len(damaged)-1] ^= 1
		stage, keys = planFixture(t, old)
		keys.History[3].Attempts = c.Attempts
		if got, err := inspectPrior(); got != Unresolved || err != statecontrol.ErrRejected {
			t.Fatal(got, err)
		}
	}
}
