// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func (h *nativeHeldControlSources) privateAccount(ctx context.Context) ([12]byte, error) {
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return [12]byte{}, e
	}
	defer cancel()
	h.operation.Lock()
	defer h.operation.Unlock()
	var result [12]byte
	if !privateLive(work) || !h.revalidateLocked() || len(h.values.AccountID) != 12 || !privateLive(work) {
		return result, errIdentityOwner
	}
	copy(result[:], h.values.AccountID)
	return result, nil
}
func privateAttempt(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if !privateLive(ctx) {
		return nil, nil, errIdentityOwner
	}
	original, _ := ctx.Deadline()
	limit := time.Now().Add(5 * time.Second)
	if original.Before(limit) {
		limit = original
	}
	work, cancel := context.WithDeadline(ctx, limit)
	return work, cancel, nil
}
func samePrivateCredentials(a, b localidentity.Credentials) bool {
	return !a.Tainted && !b.Tainted && a.RealUID != 0 && a.RealUID == a.EffectiveUID && a.RealUID == a.SavedUID && a.RealGID == a.EffectiveGID && a.RealGID == a.SavedGID && a.RealUID == b.RealUID && a.EffectiveUID == b.EffectiveUID && a.SavedUID == b.SavedUID && a.RealGID == b.RealGID && a.EffectiveGID == b.EffectiveGID && a.SavedGID == b.SavedGID && slices.Equal(a.Groups, b.Groups)
}

// Called only with the holder's operation mutex already held. Never calls the
// enclosing owner's guard (which would re-enter this mutex). Every slow syscall
// remains joined; cancellation does not claim to interrupt a blocked ReadAt.
func (h *nativeHeldControlSources) privateLowerGuard(ctx context.Context, initial localidentity.Credentials, key bool) bool {
	if !privateLive(ctx) || h.terminal.Load() || initial.RealUID != h.values.Owners.WriterUID {
		return false
	}
	current, e := localidentity.CaptureCredentials()
	if e != nil || !samePrivateCredentials(initial, current) || !privateLive(ctx) || !h.revalidateLocked() {
		return false
	}
	current, e = localidentity.CaptureCredentials()
	return e == nil && samePrivateCredentials(initial, current) && (!key || h.key != nil && h.key.ready && h.ring != nil) && privateLive(ctx)
}
func (h *nativeHeldControlSources) openPrivateKey(ctx context.Context, initial localidentity.Credentials) error {
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return e
	}
	defer cancel()
	h.operation.Lock()
	ok := h.privateLowerGuard(work, initial, false)
	path, uid := h.values.Paths.KeyFile, h.values.Owners.WriterUID
	h.operation.Unlock()
	if !ok {
		return errIdentityOwner
	}
	if h.openKey(path, uid) != nil {
		return errIdentityOwner
	}
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.privateLowerGuard(work, initial, true) {
		return errIdentityOwner
	}
	return nil
}

// The selected key is parsed only from the original held file after strict
// whole-ring validation. It never leaves custody or comes from a caller/ring ID
// accessor. The additional canonical parse cannot widen ParseKeyRing's grammar.
func (h *nativeHeldControlSources) privateSelectedKey(id secretformat.ID) (result [32]byte, ok bool) {
	if h.key == nil || !h.key.ready || h.ring == nil {
		return result, false
	}
	b, ok := h.controlBytes(h.key)
	if !ok || sha256.Sum256(b) != h.key.digest {
		return result, false
	}
	defer clear(b)
	parsed, e := secretformat.ParseKeyRing(b)
	if e != nil {
		return result, false
	}
	canonical, e := parsed.Encode()
	if e != nil {
		return result, false
	}
	defer clear(canonical)
	var document struct {
		Format  string
		Version int
		Keys    []struct{ ID, Key string }
	}
	if json.Unmarshal(canonical, &document) != nil {
		return result, false
	}
	wanted := hex.EncodeToString(id[:])
	found := false
	for _, entry := range document.Keys {
		if entry.ID != wanted {
			continue
		}
		if found {
			return result, false
		}
		decoded, e := base64.RawURLEncoding.Strict().DecodeString(entry.Key)
		if e != nil || len(decoded) != 32 {
			return result, false
		}
		copy(result[:], decoded)
		clear(decoded)
		found = true
	}
	return result, found
}
func (h *nativeHeldControlSources) checkPrivateMaterial(ctx context.Context, initial localidentity.Credentials, state statecontrol.HydratedState, at statecontrol.UTC) (result *durablePrivateMaterial, err error) {
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return nil, e
	}
	defer cancel()
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.privateLowerGuard(work, initial, true) || state.Control.Binding.Environment == ([16]byte{}) || string(state.Control.Binding.Account[:]) != h.values.AccountID || !privateUTC(at) {
		return nil, errIdentityOwner
	}
	selected, ok := h.privateSelectedKey(secretformat.ID(state.Control.ActiveKey.ID))
	clear(selected[:])
	if !ok {
		return nil, errIdentityOwner
	}
	m := &durablePrivateMaterial{signing: make(map[string]string)}
	defer func() {
		if result == nil {
			m.discard()
		}
	}()
	if len(state.Credentials) > 1200 {
		return nil, errIdentityOwner
	}
	for _, credential := range state.Credentials {
		expected := credential.Secret.Context
		if !privateLive(work) || expected.Environment != secretformat.ID(state.Control.Binding.Environment) || expected.Account != h.values.AccountID || uint16(expected.Purpose) != credential.Kind-2 || credential.Kind < 3 || credential.Kind > 4 || credential.ID == "" {
			return nil, errIdentityOwner
		}
		if _, exists := m.signing[credential.ID]; exists {
			return nil, errIdentityOwner
		}
		signing, e := h.ring.OpenSigning(credential.Secret.Bytes, expected)
		if e != nil {
			return nil, errIdentityOwner
		}
		m.signing[credential.ID] = signing
	}
	if durableendpoint.CheckActiveMaterial(durableendpoint.Binding{Environment: state.Control.Binding.Environment, Account: h.values.AccountID}, state.Endpoint.Secrets, state.Endpoint.CA, state.Endpoint.Leaf, durableendpoint.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}, h.ring) != nil || !privateLive(work) {
		return nil, errIdentityOwner
	}
	for i, row := range state.Endpoint.Secrets {
		if !privateLive(work) || row.Purpose < 3 || row.Purpose > 5 {
			return nil, errIdentityOwner
		}
		expected := secretformat.Context{Environment: secretformat.ID(state.Control.Binding.Environment), Account: h.values.AccountID, Record: secretformat.ID(row.RecordID), WrappingKey: secretformat.ID(row.WrappingKeyID), Purpose: secretformat.Purpose(row.Purpose)}
		switch i {
		case 0:
			m.ca, e = h.ring.OpenTLS(row.Envelope, expected)
		case 1:
			m.leaf, e = h.ring.OpenTLS(row.Envelope, expected)
		case 2:
			m.cursor, e = h.ring.OpenPagination(row.Envelope, expected)
		default:
			return nil, errIdentityOwner
		}
		if e != nil {
			return nil, errIdentityOwner
		}
	}
	if !h.privateLowerGuard(work, initial, true) {
		return nil, errIdentityOwner
	}
	return m, nil
}

func privatePayload(plain []byte, purpose secretformat.Purpose) bool {
	if len(plain) < 46 || len(plain) > 4112 || !bytes.Equal(plain[:8], []byte("AERVPAY\x00")) || binary.BigEndian.Uint16(plain[8:10]) != 1 || plain[10] != byte(purpose) || plain[11] != 0 || int64(binary.BigEndian.Uint32(plain[12:16])) != int64(len(plain)-16) {
		return false
	}
	body := plain[16:]
	var encoded []byte
	var e error
	switch purpose {
	case secretformat.IAMSigning, secretformat.STSSigning:
		encoded, e = secretformat.EncodeSigning(purpose, base64.StdEncoding.EncodeToString(body))
	case secretformat.TLSCA, secretformat.TLSLeaf:
		encoded, e = secretformat.EncodeTLS(purpose, body)
	case secretformat.PaginationHMAC:
		if len(body) != 32 {
			return false
		}
		var key [32]byte
		copy(key[:], body)
		encoded, e = secretformat.EncodePagination(key)
		clear(key[:])
	default:
		return false
	}
	defer clear(encoded)
	return e == nil && bytes.Equal(encoded, plain)
}
func (h *nativeHeldControlSources) sealPrivate(ctx context.Context, initial localidentity.Credentials, ticket *durableSealTicket, plain []byte) (sealed []byte, err error) {
	if ticket == nil || ticket.state == nil {
		return nil, errIdentityOwner
	}
	defer ticket.burn()
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return nil, e
	}
	defer cancel()
	h.operation.Lock()
	defer h.operation.Unlock()
	expected := ticket.state.expected
	if !h.privateLowerGuard(work, initial, true) || !privatePayload(plain, expected.Purpose) || expected.Environment == (secretformat.ID{}) || expected.Record == (secretformat.ID{}) || expected.Account != h.values.AccountID {
		return nil, errIdentityOwner
	}
	key, ok := h.privateSelectedKey(expected.WrappingKey)
	if !ok {
		return nil, errIdentityOwner
	}
	defer clear(key[:])
	block, e := aes.NewCipher(key[:])
	if e != nil {
		return nil, errIdentityOwner
	}
	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil || aead.NonceSize() != 0 || aead.Overhead() != 28 {
		return nil, errIdentityOwner
	}
	var header [32]byte
	copy(header[:8], "AERVSEC\x00")
	binary.BigEndian.PutUint16(header[8:10], 1)
	header[10] = 1
	header[11] = byte(expected.Purpose)
	copy(header[12:28], expected.WrappingKey[:])
	length := len(plain) + 28
	if length < 74 || length > 4140 {
		return nil, errIdentityOwner
	}
	binary.BigEndian.PutUint32(header[28:32], uint32(length))
	var aad [98]byte
	copy(aad[:22], "aervium/secret-aad/v1\x00")
	copy(aad[22:54], header[:])
	copy(aad[54:70], expected.Environment[:])
	copy(aad[70:82], expected.Account)
	copy(aad[82:98], expected.Record[:])
	if !h.privateLowerGuard(work, initial, true) || !ticket.consume(ctx, expected) {
		return nil, errIdentityOwner
	}
	// Exactly one random-nonce Seal follows consumption. No callback, caller nonce,
	// retry, refund or replacement connection can regenerate this private attempt.
	// #nosec G407 -- Exact NewGCMWithRandomNonce API requires an empty nonce and generates/prepends its own random nonce; authenticated Go1.27.3 src/crypto/cipher/gcm.go:89-98,113-155. Non-empty caller nonces panic; no fixed IV or override exists.
	sealed = aead.Seal(append([]byte(nil), header[:]...), nil, plain, aad[:])
	if !h.privateLowerGuard(work, initial, true) {
		clear(sealed)
		return nil, errIdentityOwner
	}
	return sealed, nil
}
