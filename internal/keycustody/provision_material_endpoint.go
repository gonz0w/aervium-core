// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func provisionCertificateTimes(at statecontrol.UTC) (int64, int64, error) {
	const max = int64(253402300799)
	if at.Seconds < 0 || at.Seconds > max-31536000 || at.Nanoseconds < 0 || at.Nanoseconds > 999999999 {
		return 0, 0, errProvisionMaterial
	}
	return at.Seconds + 31536000, at.Seconds + 2592000, nil
}

// Exact template metadata follows endpoint-trust-schema-v1: no developer TLS
// defaults, environment-dependent SKI, backdating or automatic serial choice.
func provisionCertificateTemplate(at statecontrol.UTC, serial [16]byte, ca bool, ski [20]byte) (*x509.Certificate, error) {
	caEnd, leafEnd, e := provisionCertificateTimes(at)
	if e != nil || serial == ([16]byte{}) {
		return nil, errProvisionMaterial
	}
	c := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(serial[:]), SignatureAlgorithm: x509.ECDSAWithSHA256, NotBefore: time.Unix(at.Seconds, 0).UTC(), NotAfter: time.Unix(leafEnd, 0).UTC(), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	if ca {
		c.Subject = pkix.Name{CommonName: "Aervium local CA"}
		c.NotAfter = time.Unix(caEnd, 0).UTC()
		c.IsCA = true
		c.MaxPathLen = 0
		c.MaxPathLenZero = true
		c.KeyUsage |= x509.KeyUsageCertSign
		c.SubjectKeyId = append([]byte(nil), ski[:]...)
	} else {
		c.Subject = pkix.Name{CommonName: "Aervium loopback endpoint"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		c.AuthorityKeyId = append([]byte(nil), ski[:]...)
		c.DNSNames = []string{"localhost"}
		c.IPAddresses = []net.IP{net.IP{127, 0, 0, 1}, net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
	}
	return c, nil
}
func (m *provisionMaterial) generateEndpoint(ctx context.Context, at statecontrol.UTC) error {
	if !helperLive(ctx) {
		return errProvisionMaterial
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil || !helperLive(ctx) {
		return errProvisionMaterial
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil || !helperLive(ctx) || caKey.PublicKey.Equal(&leafKey.PublicKey) {
		return errProvisionMaterial
	}
	point, e := caKey.PublicKey.Bytes()
	if e != nil || len(point) != 65 {
		return errProvisionMaterial
	}
	hash := sha256.Sum256(point)
	var ski [20]byte
	copy(ski[:], hash[:20])
	var serials [2][16]byte
	if !provisionFill(ctx, serials[0][:]) || !provisionFill(ctx, serials[1][:]) || !provisionDistinct(serials[:]...) {
		return errProvisionMaterial
	}
	caTemplate, e := provisionCertificateTemplate(at, serials[0], true, ski)
	if e != nil || !helperLive(ctx) {
		return errProvisionMaterial
	}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if e != nil || len(caDER) < 1 || len(caDER) > 8192 || !helperLive(ctx) {
		return errProvisionMaterial
	}
	// The actual parsed issued CA, never its unissued template, is the issuer.
	issuer, e := x509.ParseCertificate(caDER)
	if e != nil || !helperLive(ctx) || issuer.CheckSignatureFrom(issuer) != nil || !helperLive(ctx) {
		return errProvisionMaterial
	}
	leafTemplate, e := provisionCertificateTemplate(at, serials[1], false, ski)
	if e != nil || !helperLive(ctx) {
		return errProvisionMaterial
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, &leafKey.PublicKey, caKey)
	if e != nil || len(leafDER) < 1 || len(leafDER) > 8192 || !helperLive(ctx) {
		return errProvisionMaterial
	}
	ders := [2][]byte{caDER, leafDER}
	keys := [2]*ecdsa.PrivateKey{caKey, leafKey}
	binding := durableendpoint.Binding{Environment: m.environment, Account: string(m.account[:])}
	for i, der := range ders {
		end := at.Seconds + 31536000
		if i == 1 {
			end = at.Seconds + 2592000
		}
		m.bootstrapState.Certificates[i] = durableendpoint.CertificateRow{Binding: binding, RecordID: m.endpointIDs[i], IssuerID: m.endpointIDs[0], Purpose: uint16(i + 3), IssuerPurpose: 3, Contract: 1, DER: der, Digest: sha256.Sum256(der), Serial: serials[i], Issued: durableendpoint.UTC{Seconds: at.Seconds, Nanoseconds: at.Nanoseconds}, NotBeforeSeconds: at.Seconds, NotAfterSeconds: end}
		if !helperLive(ctx) {
			return errProvisionMaterial
		}
		privateDER, e := x509.MarshalPKCS8PrivateKey(keys[i])
		if e != nil || !helperLive(ctx) {
			clear(privateDER)
			return errProvisionMaterial
		}
		m.plaintextFrames[i+1], e = secretformat.EncodeTLS(secretformat.Purpose(i+3), privateDER)
		clear(privateDER)
		if e != nil || !helperLive(ctx) {
			return errProvisionMaterial
		}
	}
	var cursor [32]byte
	defer clear(cursor[:])
	if !provisionFill(ctx, cursor[:]) || cursor == ([32]byte{}) {
		return errProvisionMaterial
	}
	m.plaintextFrames[3], e = secretformat.EncodePagination(cursor)
	if e != nil || !helperLive(ctx) {
		return errProvisionMaterial
	}
	return nil
}
