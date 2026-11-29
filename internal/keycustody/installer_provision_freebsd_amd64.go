// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

func (p *nativeDatabaseChild) remainingChecks() int {
	if p == nil || !p.ready || p.uncertain || p.joined || p.checks < 0 || p.checks > databaseworker.MaxChecks {
		return 0
	}
	return databaseworker.MaxChecks - p.checks
}

func (o *installerOriginalProvision) sealOriginal(ctx context.Context, t *installerSealTicket, index int) ([]byte, error) {
	if o == nil || o.material == nil || o.attempt == nil || t == nil || t.state == nil || t.state.owner != o.attempt || index < 0 || index > 3 {
		return nil, errIdentityOwner
	}
	defer t.state.used.Store(true)
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return nil, e
	}
	defer cancel()
	s, m := o.owner(), o.material
	f := o.database.freshFlow
	if s == nil || ctx != m.ctx || s.publisher == nil || !s.publisher.keyReady || f == nil || f.done || f.phase != databaseworker.BeginFresh || f.binding != o.attempt.binding || f.key != o.attempt.key || m.wrappingID != o.attempt.key.ID || !privateLive(work) || s.guard() != nil || !privateLive(work) {
		return nil, errIdentityOwner
	}
	plain := m.plaintextFrames[index]
	expected := t.state.expected
	if !privateLive(work) || !privatePayload(plain, expected.Purpose) || !privateLive(work) || expected.Environment != secretformat.ID(m.environment) || expected.Account != string(m.account[:]) || expected.WrappingKey != secretformat.ID(m.wrappingID) {
		return nil, errIdentityOwner
	}
	block, e := aes.NewCipher(m.wrapping[:])
	if e != nil || !privateLive(work) {
		return nil, errIdentityOwner
	}
	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil || aead.NonceSize() != 0 || aead.Overhead() != 28 || !privateLive(work) {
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
	if !privateLive(work) || !t.consume(ctx, expected) {
		return nil, errIdentityOwner
	}
	// #nosec G407 -- NewGCMWithRandomNonce requires nil nonce and generates/prepends its own random nonce; authenticated Go1.27.3 gcm.go API. A supplied nonce panics; this fixed owner provides no override or retry.
	sealed := aead.Seal(append([]byte(nil), header[:]...), nil, plain, aad[:])
	if !privateLive(work) || s.guard() != nil || !privateLive(work) {
		clear(sealed)
		return nil, errIdentityLifetimeShutdown
	}
	return sealed, nil
}
