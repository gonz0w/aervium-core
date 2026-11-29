// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Selected tests use only literal public metadata and before-effect refusals.
// They NEVER invoke entropy, key/certificate/credential generation or parsing,
// signatures, encryption, native/filesystem/helper/worker/database operations.
func TestProvisionMaterialPureNullGateBeforeEffects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var account [12]byte
	copy(account[:], "000000000001")
	if material, err := newProvisionMaterial(ctx, account); material != nil || err != errProvisionMaterial {
		t.Fatal("null activation did not refuse before entropy")
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if m, e := newProvisionMaterial(ctx, account); m != nil || e != errProvisionMaterial {
			t.Fatal("invalid entry reached generation")
		}
	}
}
func TestProvisionMaterialPureMetadataBoundsAndNoNormalization(t *testing.T) {
	var account [12]byte
	copy(account[:], "000000000001")
	if !provisionAccount(account) {
		t.Fatal("account metadata rejected")
	}
	account[0] = 'x'
	if provisionAccount(account) {
		t.Fatal("account syntax widened")
	}
	var one, two [16]byte
	one[0] = 1
	two[0] = 2
	if !provisionDistinct(one, two) || provisionDistinct(one, one) || provisionDistinct(one, [16]byte{}) {
		t.Fatal("nonzero distinct opaque metadata check failed")
	}
	for _, at := range []statecontrol.UTC{{Seconds: -1}, {Nanoseconds: -1}, {Nanoseconds: 1000000000}, {Seconds: 253402300799 - 31536000 + 1}} {
		if _, _, e := provisionCertificateTimes(at); e != errProvisionMaterial {
			t.Fatal("invalid/overflow UTC normalized")
		}
	}
	at := statecontrol.UTC{Seconds: 253402300799 - 31536000, Nanoseconds: 999999999}
	ca, leaf, e := provisionCertificateTimes(at)
	if e != nil || ca != 253402300799 || leaf != at.Seconds+2592000 {
		t.Fatal("fixed full duration clipped/overflowed")
	}
}
func TestProvisionMaterialPureCertificateTemplateMetadataOnly(t *testing.T) {
	at := statecontrol.UTC{Seconds: 1792620000, Nanoseconds: 123456789}
	var serial [16]byte
	serial[0] = 0x80
	serial[15] = 1
	var ski [20]byte
	ski[0] = 1
	ca, e := provisionCertificateTemplate(at, serial, true, ski)
	if e != nil {
		t.Fatal(e)
	}
	if ca.Subject.CommonName != "Aervium local CA" || !ca.IsCA || !ca.BasicConstraintsValid || !ca.MaxPathLenZero || ca.MaxPathLen != 0 || ca.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature || len(ca.ExtKeyUsage) != 0 || len(ca.AuthorityKeyId) != 0 || len(ca.SubjectKeyId) != 20 || ca.NotBefore.Unix() != at.Seconds || ca.NotBefore.Nanosecond() != 0 || ca.NotAfter.Unix() != at.Seconds+31536000 || ca.SerialNumber.Sign() != 1 || ca.SerialNumber.BitLen() != 128 {
		t.Fatal("CA fixed metadata differs")
	}
	leaf, e := provisionCertificateTemplate(at, serial, false, ski)
	if e != nil {
		t.Fatal(e)
	}
	if leaf.Subject.CommonName != "Aervium loopback endpoint" || leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.SubjectKeyId) != 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(leaf.AuthorityKeyId) != 20 || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "localhost" || len(leaf.IPAddresses) != 2 || leaf.IPAddresses[0].String() != "127.0.0.1" || leaf.IPAddresses[1].String() != "::1" || leaf.NotAfter.Unix() != at.Seconds+2592000 || leaf.NotBefore.Nanosecond() != 0 {
		t.Fatal("leaf fixed metadata differs")
	}
	if _, e := provisionCertificateTemplate(at, [16]byte{}, true, ski); e != errProvisionMaterial {
		t.Fatal("zero serial admitted")
	}
}
func TestProvisionMaterialPureRefuseBeforeAnyGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var account [12]byte
	copy(account[:], "000000000001")
	var env [16]byte
	env[0] = 1
	for _, m := range []*provisionMaterial{nil, {ctx: ctx, account: account, environment: env, closed: true}, {ctx: ctx, account: account, environment: env, wrappingEntered: true}, {ctx: ctx, account: account, environment: env, failed: true}} {
		if m.generateWrapping(ctx) != errProvisionMaterial {
			t.Fatal("terminal wrapping state reached entropy")
		}
	}
	m := &provisionMaterial{ctx: ctx, account: account, environment: env, wrappingEntered: true, ring: &secretformat.KeyRing{}}
	// Invalid UTC refuses before any key or credential operation; an empty
	// literal ring is only a sentinel and is neither parsed nor consumed.
	if m.bootstrap(ctx, statecontrol.UTC{Seconds: -1}) != errProvisionMaterial || !m.failed || m.ring != nil {
		t.Fatal("invalid clock reached generation or retained material")
	}
	if m.bootstrap(ctx, statecontrol.UTC{}) != errProvisionMaterial {
		t.Fatal("rejected one-attempt material revived")
	}
	m = &provisionMaterial{ctx: ctx, account: account, environment: env}
	other, stop := context.WithCancel(ctx)
	defer stop()
	if m.generateWrapping(other) != errProvisionMaterial {
		t.Fatal("replacement context admitted")
	}
	for _, missing := range []context.Context{nil} {
		if provisionFill(missing, nil) {
			t.Fatal("invalid random-read entry admitted")
		}
	}
}
func TestProvisionMaterialPureTerminalMetadataCleanupAndRedaction(t *testing.T) {
	m := &provisionMaterial{environment: [16]byte{1}, wrappingID: [16]byte{2}, signingRecordID: [16]byte{3}, endpointIDs: [3][16]byte{{4}, {5}, {6}}, requestID: [16]byte{7}, auditEventIDs: [2][16]byte{{8}, {9}}}
	if strings.Contains(fmt.Sprintf("%v %#v", m, m), "environment") {
		t.Fatal("metadata/private diagnostics exposed")
	}
	m.close()
	m.close()
	if !m.closed || m.environment != ([16]byte{}) || m.wrappingID != ([16]byte{}) || m.signingRecordID != ([16]byte{}) || m.endpointIDs != ([3][16]byte{}) || m.requestID != ([16]byte{}) || m.auditEventIDs != ([2][16]byte{}) || m.ctx != nil || m.ring != nil {
		t.Fatal("terminal metadata retained/reopened")
	}
	var absent *provisionMaterial
	absent.close()
}
