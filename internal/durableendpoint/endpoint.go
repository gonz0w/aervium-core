// SPDX-License-Identifier: BSD-3-Clause
// Package durableendpoint validates supplied stored endpoint rows. Its results
// are detached metadata, not custody, clock, signer, listener or readiness rights.
package durableendpoint

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/gonz0w/aervium-core/internal/secretformat"
)

var ErrEndpoint = errors.New("durable endpoint rejected")

const MaxLifetimes = 4096

type Binding struct {
	Environment [16]byte
	Account     string
}
type UTC struct {
	Seconds     int64
	Nanoseconds int32
}
type LifetimeRow struct {
	Binding       Binding
	RecordID      [16]byte
	Purpose, Slot uint16
}
type CertificateRow struct {
	Binding                           Binding
	RecordID, IssuerID                [16]byte
	Purpose, IssuerPurpose, Contract  uint16
	DER                               []byte
	Digest                            [32]byte
	Serial                            [16]byte
	Issued                            UTC
	NotBeforeSeconds, NotAfterSeconds int64
}
type SecretRow struct {
	Binding                                          Binding
	RecordID, WrappingKeyID                          [16]byte
	Purpose, Slot, EnvelopeContract, PayloadContract uint16
	Envelope                                         []byte
}
type ActiveRow struct {
	Binding                               Binding
	CertificateContract, CursorContract   uint16
	CA, Leaf, Cursor                      [16]byte
	CAPurpose, LeafPurpose, CursorPurpose uint16
}
type certificateSummary struct {
	digest        [32]byte
	public        [65]byte
	purpose       uint16
	issuer        [16]byte
	before, after int64
}
type validatorState struct {
	mu               sync.Mutex
	ctx              context.Context
	active           ActiveRow
	lifetimes        map[[16]byte]LifetimeRow
	slots            [4097]bool
	certificates     map[[16]byte]certificateSummary
	digests          map[[32]byte]bool
	serials          map[[32]byte]bool
	secrets          [3]SecretRow
	present          [3]bool
	caDER, leafDER   []byte
	failed, finished bool
}
type Validator struct{ state *validatorState }
type Snapshot struct{ state *snapshotState }
type snapshotState struct {
	binding                 Binding
	active                  ActiveRow
	secrets                 [3]SecretRow
	caDER, leafDER          []byte
	lifetimes, certificates int
}

func (Validator) String() string     { return "[durable endpoint validator redacted]" }
func (v Validator) GoString() string { return v.String() }
func (Snapshot) String() string      { return "[durable endpoint snapshot redacted]" }
func (s Snapshot) GoString() string  { return s.String() }
func (SecretRow) String() string     { return "[durable endpoint secret row redacted]" }
func (s SecretRow) GoString() string { return s.String() }
func live(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}
func binding(b Binding) bool {
	if b.Environment == ([16]byte{}) || len(b.Account) != 12 {
		return false
	}
	for _, c := range []byte(b.Account) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func utc(t UTC) bool {
	return t.Seconds >= 0 && t.Seconds <= 253402300799 && t.Nanoseconds >= 0 && t.Nanoseconds <= 999999999
}
func New(ctx context.Context, a ActiveRow) (*Validator, error) {
	if !live(ctx) || !binding(a.Binding) || a.CertificateContract != 1 || a.CursorContract != 1 || a.CAPurpose != 3 || a.LeafPurpose != 4 || a.CursorPurpose != 5 || a.CA == ([16]byte{}) || a.Leaf == ([16]byte{}) || a.Cursor == ([16]byte{}) || a.CA == a.Leaf || a.CA == a.Cursor || a.Leaf == a.Cursor {
		return nil, ErrEndpoint
	}
	return &Validator{state: &validatorState{ctx: ctx, active: a, lifetimes: make(map[[16]byte]LifetimeRow), certificates: make(map[[16]byte]certificateSummary), digests: make(map[[32]byte]bool), serials: make(map[[32]byte]bool)}}, nil
}
func (v *Validator) enter() (*validatorState, bool) {
	if v == nil || v.state == nil || !v.state.mu.TryLock() {
		return nil, false
	}
	s := v.state
	if s.failed || s.finished || !live(s.ctx) {
		s.failed = true
		s.mu.Unlock()
		return nil, false
	}
	return s, true
}
func (s *validatorState) refuse() error { s.failed = true; return ErrEndpoint }
func (v *Validator) AddLifetime(r LifetimeRow) error {
	s, ok := v.enter()
	if !ok {
		return ErrEndpoint
	}
	defer s.mu.Unlock()
	if r.Binding != s.active.Binding || r.RecordID == ([16]byte{}) || r.Purpose < 3 || r.Purpose > 5 || r.Slot < 1 || r.Slot > 4096 || len(s.lifetimes) >= 4096 || s.slots[r.Slot] {
		return s.refuse()
	}
	if _, exists := s.lifetimes[r.RecordID]; exists {
		return s.refuse()
	}
	s.lifetimes[r.RecordID] = r
	s.slots[r.Slot] = true
	return nil
}

// HasRecord supplies metadata membership for the loader's cross-registry secret
// ID disjointness check, never an authoritative uniqueness or ownership token.
func (v *Validator) HasRecord(id [16]byte) bool {
	if v == nil || v.state == nil {
		return false
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	_, ok := v.state.lifetimes[id]
	return ok
}

// AddCertificate consumes CAs before leaves. Only bounded summaries are kept;
// issuerDER comes from a fixed original-row lookup and must hash-match the
// already checked retained CA. No issuer callback or arbitrary trust pool exists.
func (v *Validator) AddCertificate(r CertificateRow, issuerDER []byte) error {
	s, ok := v.enter()
	if !ok {
		return ErrEndpoint
	}
	defer s.mu.Unlock()
	l, exists := s.lifetimes[r.RecordID]
	if !exists || l.Purpose != r.Purpose || r.Binding != s.active.Binding || r.Contract != 1 || r.IssuerPurpose != 3 || r.Purpose < 3 || r.Purpose > 4 || r.IssuerID == ([16]byte{}) || r.Serial == ([16]byte{}) || !utc(r.Issued) || r.NotBeforeSeconds != r.Issued.Seconds || r.NotAfterSeconds > 253402300799 || r.NotAfterSeconds < 0 || len(r.DER) < 1 || len(r.DER) > 8192 || sha256.Sum256(r.DER) != r.Digest {
		return s.refuse()
	}
	if _, exists = s.certificates[r.RecordID]; exists || s.digests[r.Digest] {
		return s.refuse()
	}
	c, err := x509.ParseCertificate(r.DER)
	if err != nil || !bytes.Equal(c.Raw, r.DER) || !profile(c, r.Purpose) || c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > 128 {
		return s.refuse()
	}
	var serial [16]byte
	c.SerialNumber.FillBytes(serial[:])
	if serial != r.Serial || c.NotBefore.Nanosecond() != 0 || c.NotAfter.Nanosecond() != 0 || c.NotBefore.Unix() != r.NotBeforeSeconds || c.NotAfter.Unix() != r.NotAfterSeconds {
		return s.refuse()
	}
	duration := int64(31536000)
	if r.Purpose == 4 {
		duration = 2592000
	}
	if r.NotBeforeSeconds > 253402300799-duration || r.NotAfterSeconds != r.NotBeforeSeconds+duration {
		return s.refuse()
	}
	pub, _ := c.PublicKey.(*ecdsa.PublicKey)
	point, pointErr := pub.Bytes()
	if pointErr != nil || len(point) != 65 {
		return s.refuse()
	}
	if r.Purpose == 3 {
		if r.IssuerID != r.RecordID || !bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil {
			return s.refuse()
		}
	} else {
		issuer, found := s.certificates[r.IssuerID]
		if !found || issuer.purpose != 3 || r.IssuerID == r.RecordID || len(issuerDER) < 1 || len(issuerDER) > 8192 || sha256.Sum256(issuerDER) != issuer.digest || r.NotBeforeSeconds < issuer.before || r.NotAfterSeconds > issuer.after || bytes.Equal(point, issuer.public[:]) {
			return s.refuse()
		}
		ca, err := x509.ParseCertificate(issuerDER)
		if err != nil || !bytes.Equal(c.RawIssuer, ca.RawSubject) || !bytes.Equal(c.AuthorityKeyId, ca.SubjectKeyId) || c.CheckSignatureFrom(ca) != nil {
			return s.refuse()
		}
	}
	var serialKey [32]byte
	copy(serialKey[:16], r.IssuerID[:])
	copy(serialKey[16:], r.Serial[:])
	if s.serials[serialKey] {
		return s.refuse()
	}
	var public [65]byte
	copy(public[:], point)
	s.certificates[r.RecordID] = certificateSummary{r.Digest, public, r.Purpose, r.IssuerID, r.NotBeforeSeconds, r.NotAfterSeconds}
	s.digests[r.Digest] = true
	s.serials[serialKey] = true
	if r.RecordID == s.active.CA {
		s.caDER = bytes.Clone(r.DER)
	}
	if r.RecordID == s.active.Leaf {
		s.leafDER = bytes.Clone(r.DER)
	}
	if !live(s.ctx) {
		return s.refuse()
	}
	return nil
}
func (v *Validator) AddSecret(r SecretRow) error {
	s, ok := v.enter()
	if !ok {
		return ErrEndpoint
	}
	defer s.mu.Unlock()
	l, exists := s.lifetimes[r.RecordID]
	if !exists || l.Purpose != r.Purpose || r.Binding != s.active.Binding || r.Purpose < 3 || r.Purpose > 5 || r.Slot < 1 || r.Slot > 2 || r.WrappingKeyID == ([16]byte{}) || r.EnvelopeContract != 1 || r.PayloadContract != 1 {
		return s.refuse()
	}
	i := int(r.Purpose - 3)
	wanted := [3][16]byte{s.active.CA, s.active.Leaf, s.active.Cursor}
	if s.present[i] || r.RecordID != wanted[i] || !envelope(r) {
		return s.refuse()
	}
	r.Envelope = bytes.Clone(r.Envelope)
	s.secrets[i] = r
	s.present[i] = true
	return nil
}
func envelope(r SecretRow) bool {
	b := r.Envelope
	if r.Purpose == 5 {
		if len(b) != 108 {
			return false
		}
	} else if len(b) < 77 || len(b) > 4172 {
		return false
	}
	size := len(b) - 32
	if size < 1 || size > 4140 {
		return false
	}
	return bytes.Equal(b[:8], []byte("AERVSEC\x00")) && binary.BigEndian.Uint16(b[8:10]) == 1 && b[10] == 1 && uint16(b[11]) == r.Purpose && bytes.Equal(b[12:28], r.WrappingKeyID[:]) && binary.BigEndian.Uint32(b[28:32]) == uint32(size)
}
func (v *Validator) Finish() (Snapshot, error) {
	s, ok := v.enter()
	if !ok {
		return Snapshot{}, ErrEndpoint
	}
	defer s.mu.Unlock()
	for id, l := range s.lifetimes {
		_, present := s.certificates[id]
		if present != (l.Purpose != 5) {
			return Snapshot{}, s.refuse()
		}
	}
	for i, present := range s.present {
		if !present || s.secrets[i].RecordID == ([16]byte{}) {
			return Snapshot{}, s.refuse()
		}
	}
	ca, caOK := s.certificates[s.active.CA]
	leaf, leafOK := s.certificates[s.active.Leaf]
	if !caOK || !leafOK || ca.purpose != 3 || leaf.purpose != 4 || leaf.issuer != s.active.CA || len(s.caDER) == 0 || len(s.leafDER) == 0 || !live(s.ctx) {
		return Snapshot{}, s.refuse()
	}
	s.finished = true
	out := &snapshotState{binding: s.active.Binding, active: s.active, lifetimes: len(s.lifetimes), certificates: len(s.certificates), caDER: bytes.Clone(s.caDER), leafDER: bytes.Clone(s.leafDER)}
	for i, r := range s.secrets {
		r.Envelope = bytes.Clone(r.Envelope)
		out.secrets[i] = r
	}
	return Snapshot{out}, nil
}
func (s Snapshot) Secrets() ([3]SecretRow, error) {
	var out [3]SecretRow
	if s.state == nil {
		return out, ErrEndpoint
	}
	for i, r := range s.state.secrets {
		r.Envelope = bytes.Clone(r.Envelope)
		out[i] = r
	}
	return out, nil
}
func (s Snapshot) Certificates() ([]byte, []byte, error) {
	if s.state == nil {
		return nil, nil, ErrEndpoint
	}
	return bytes.Clone(s.state.caDER), bytes.Clone(s.state.leafDER), nil
}
func (s Snapshot) Counts() (int, int) {
	if s.state == nil {
		return 0, 0
	}
	return s.state.lifetimes, s.state.certificates
}

// CheckAt uses supplied detached UTC only. A parent must separately confirm its
// live clock/watermark and custody before each handshake/private/public use.
func (s Snapshot) CheckAt(now UTC) error {
	if s.state == nil || !utc(now) {
		return ErrEndpoint
	}
	ca, e := x509.ParseCertificate(s.state.caDER)
	if e != nil {
		return ErrEndpoint
	}
	leaf, e := x509.ParseCertificate(s.state.leafDER)
	if e != nil {
		return ErrEndpoint
	}
	for _, c := range []*x509.Certificate{ca, leaf} {
		if now.Seconds < c.NotBefore.Unix() || now.Seconds >= c.NotAfter.Unix() {
			return ErrEndpoint
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		chains, e := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Unix(now.Seconds, int64(now.Nanoseconds)).UTC(), DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if e != nil || len(chains) != 1 || len(chains[0]) != 2 || !bytes.Equal(chains[0][1].Raw, ca.Raw) {
			return ErrEndpoint
		}
	}
	return nil
}

// CheckPrivate compares decoded typed material with the original certificates,
// without returning a CA signer or retaining a ring. These supplied bytes are
// not a substitute for parent-owned key-file/clock/use custody.
func (s Snapshot) CheckPrivate(ring *secretformat.KeyRing) error {
	if s.state == nil || ring == nil {
		return ErrEndpoint
	}
	var keys [2]*ecdsa.PrivateKey
	for i := 0; i < 2; i++ {
		r := s.state.secrets[i]
		purpose := [2]secretformat.Purpose{secretformat.TLSCA, secretformat.TLSLeaf}[i]
		if r.Purpose != uint16(purpose) {
			return ErrEndpoint
		}
		c := secretformat.Context{Environment: secretformat.ID(r.Binding.Environment), Account: r.Binding.Account, Record: secretformat.ID(r.RecordID), WrappingKey: secretformat.ID(r.WrappingKeyID), Purpose: purpose}
		key, e := ring.OpenTLS(r.Envelope, c)
		if e != nil {
			return ErrEndpoint
		}
		keys[i] = key
		der := s.state.caDER
		if i == 1 {
			der = s.state.leafDER
		}
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return ErrEndpoint
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || !key.PublicKey.Equal(pub) {
			return ErrEndpoint
		}
	}
	if keys[0].PublicKey.Equal(&keys[1].PublicKey) {
		return ErrEndpoint
	}
	r := s.state.secrets[2]
	_, e := ring.OpenPagination(r.Envelope, secretformat.Context{Environment: secretformat.ID(r.Binding.Environment), Account: r.Binding.Account, Record: secretformat.ID(r.RecordID), WrappingKey: secretformat.ID(r.WrappingKeyID), Purpose: secretformat.PaginationHMAC})
	if e != nil {
		return ErrEndpoint
	}
	return nil
}

// CheckActiveMaterial rechecks only the active DTO after its bounded IPC
// transfer. Expected context comes from the parent owner, never these rows.
// This authenticates supplied ciphertext/DER with an already held ring; it does
// not admit history, original issuance nanoseconds, live clock/custody, a signer
// or service readiness. A successful return cannot be saved as use authority.
func CheckActiveMaterial(expected Binding, rows [3]SecretRow, caDER, leafDER []byte, now UTC, ring *secretformat.KeyRing) error {
	if !binding(expected) || !utc(now) || ring == nil || len(caDER) < 1 || len(caDER) > 8192 || len(leafDER) < 1 || len(leafDER) > 8192 {
		return ErrEndpoint
	}
	caDER = bytes.Clone(caDER)
	leafDER = bytes.Clone(leafDER)
	if rows[0].RecordID == rows[1].RecordID || rows[0].RecordID == rows[2].RecordID || rows[1].RecordID == rows[2].RecordID {
		return ErrEndpoint
	}
	for i := 0; i < 3; i++ {
		r := rows[i]
		if r.Binding != expected || r.RecordID == ([16]byte{}) || r.WrappingKeyID == ([16]byte{}) || r.Slot < 1 || r.Slot > 2 || r.EnvelopeContract != 1 || r.PayloadContract != 1 || int(r.Purpose) != 3+i || !envelope(r) {
			return ErrEndpoint
		}
		r.Envelope = bytes.Clone(r.Envelope)
		rows[i] = r
	}
	ca, e := activePublic(caDER, 3)
	if e != nil {
		return ErrEndpoint
	}
	leaf, e := activePublic(leafDER, 4)
	if e != nil {
		return ErrEndpoint
	}
	caPub, ok := ca.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return ErrEndpoint
	}
	leafPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || caPub.Equal(leafPub) {
		return ErrEndpoint
	}
	if !bytes.Equal(ca.RawIssuer, ca.RawSubject) || ca.CheckSignatureFrom(ca) != nil || !bytes.Equal(leaf.RawIssuer, ca.RawSubject) || !bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId) || leaf.CheckSignatureFrom(ca) != nil || leaf.NotBefore.Before(ca.NotBefore) || leaf.NotAfter.After(ca.NotAfter) {
		return ErrEndpoint
	}
	s := Snapshot{&snapshotState{binding: expected, secrets: rows, caDER: caDER, leafDER: leafDER}}
	if s.CheckAt(now) != nil || s.CheckPrivate(ring) != nil {
		return ErrEndpoint
	}
	return nil
}
func activePublic(der []byte, purpose uint16) (*x509.Certificate, error) {
	if len(der) < 1 || len(der) > 8192 {
		return nil, ErrEndpoint
	}
	c, e := x509.ParseCertificate(der)
	if e != nil || !bytes.Equal(c.Raw, der) || !profile(c, purpose) || c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() > 128 || c.NotBefore.Nanosecond() != 0 || c.NotAfter.Nanosecond() != 0 {
		return nil, ErrEndpoint
	}
	before, after := c.NotBefore.Unix(), c.NotAfter.Unix()
	duration := int64(31536000)
	if purpose == 4 {
		duration = 2592000
	}
	if before < 0 || before > 253402300799-duration || after != before+duration {
		return nil, ErrEndpoint
	}
	return c, nil
}

func extensionSet(c *x509.Certificate, purpose uint16) bool {
	want := map[string]bool{"2.5.29.15": true, "2.5.29.19": true}
	if purpose == 3 {
		want["2.5.29.14"] = false
	} else {
		want["2.5.29.37"] = false
		want["2.5.29.35"] = false
		want["2.5.29.17"] = false
	}
	if len(c.Extensions) != len(want) || len(c.UnhandledCriticalExtensions) != 0 {
		return false
	}
	seen := make(map[string]bool)
	for _, ext := range c.Extensions {
		id := ext.Id.String()
		critical, ok := want[id]
		if !ok || seen[id] || ext.Critical != critical {
			return false
		}
		seen[id] = true
	}
	return true
}
func profile(c *x509.Certificate, purpose uint16) bool {
	if c == nil || purpose < 3 || purpose > 4 || c.Version != 3 || c.SignatureAlgorithm != x509.ECDSAWithSHA256 || c.PublicKeyAlgorithm != x509.ECDSA || !c.BasicConstraintsValid || !extensionSet(c, purpose) || len(c.UnknownExtKeyUsage) != 0 || len(c.EmailAddresses) != 0 || len(c.URIs) != 0 {
		return false
	}
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return false
	}
	point, err := pub.Bytes()
	if err != nil || len(point) != 65 {
		return false
	}
	name := "Aervium local CA"
	if purpose == 4 {
		name = "Aervium loopback endpoint"
	}
	// Name bytes use the same single-CN pkix encoding required by the contract.
	wantName := subject(name)
	if !bytes.Equal(c.RawSubject, wantName) {
		return false
	}
	if purpose == 3 {
		sum := sha256.Sum256(point)
		return c.IsCA && c.MaxPathLen == 0 && c.MaxPathLenZero && c.KeyUsage == x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature && len(c.ExtKeyUsage) == 0 && len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 && len(c.AuthorityKeyId) == 0 && bytes.Equal(c.SubjectKeyId, sum[:20])
	}
	if c.IsCA || c.MaxPathLenZero || c.MaxPathLen != -1 || c.KeyUsage != x509.KeyUsageDigitalSignature || len(c.SubjectKeyId) != 0 || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(c.DNSNames) != 1 || c.DNSNames[0] != "localhost" || len(c.IPAddresses) != 2 || len(c.AuthorityKeyId) != 20 {
		return false
	}
	return c.IPAddresses[0].String() == "127.0.0.1" && c.IPAddresses[1].String() == "::1" || c.IPAddresses[1].String() == "127.0.0.1" && c.IPAddresses[0].String() == "::1"
}
func subject(cn string) []byte {
	b, _ := asn1.Marshal((pkix.Name{CommonName: cn}).ToRDNSequence())
	return b
}
