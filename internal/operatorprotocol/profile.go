// SPDX-License-Identifier: BSD-3-Clause
package operatorprotocol

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

const MaxProfileBytes = 16384

type ProfileInput struct {
	EnvironmentID                string
	PublicCADER                  []byte
	AccessKeyID, SecretAccessKey string
}

func (ProfileInput) String() string     { return "[bootstrap profile input redacted]" }
func (p ProfileInput) GoString() string { return p.String() }

type profileWire struct {
	Format          string `json:"format"`
	Version         int    `json:"version"`
	EnvironmentID   string `json:"environment_id"`
	Account         string `json:"account"`
	Region          string `json:"region"`
	IAMEndpoint     string `json:"iam_endpoint"`
	STSEndpoint     string `json:"sts_endpoint"`
	CADER           string `json:"ca_der"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

type Profile struct {
	wire  profileWire
	valid bool
}

func (Profile) String() string     { return "[bootstrap profile redacted]" }
func (p Profile) GoString() string { return p.String() }

// NewProfile serializes supplied material without generating credentials or
// proving CA/registry/commit/native binding. Real publication requires that owner.
func NewProfile(c *durableconfig.Config, input ProfileInput) (*Profile, error) {
	v, err := c.Values()
	if err != nil || len(input.PublicCADER) < 1 || len(input.PublicCADER) > 8192 {
		return nil, ErrProtocol
	}
	w := profileWire{"aervium-bootstrap-profile", 1, input.EnvironmentID, v.AccountID, "us-east-1", endpoint(v.Listen.IAMPort), endpoint(v.Listen.STSPort), base64.StdEncoding.EncodeToString(input.PublicCADER), input.AccessKeyID, input.SecretAccessKey}
	if !validProfile(w) {
		return nil, ErrProtocol
	}
	return &Profile{wire: w, valid: true}, nil
}
func endpoint(port uint16) string { return "https://127.0.0.1:" + strconv.Itoa(int(port)) }
func validEndpoint(s string) bool {
	const prefix = "https://127.0.0.1:"
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	n, e := strconv.ParseUint(s[len(prefix):], 10, 16)
	return e == nil && n >= 1024 && s == endpoint(uint16(n))
}
func validProfile(w profileWire) bool {
	if w.Format != "aervium-bootstrap-profile" || w.Version != 1 || w.Region != "us-east-1" || len(w.EnvironmentID) != 32 || len(w.Account) != 12 || !validEndpoint(w.IAMEndpoint) || !validEndpoint(w.STSEndpoint) || w.IAMEndpoint == w.STSEndpoint {
		return false
	}
	if !nonzeroID(w.EnvironmentID) || !account(w.Account) {
		return false
	}
	if len(w.AccessKeyID) != 20 || !strings.HasPrefix(w.AccessKeyID, "AKIA") {
		return false
	}
	for _, c := range w.AccessKeyID[4:] {
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return false
		}
	}
	if len(w.CADER) < 1 || len(w.CADER) > base64.StdEncoding.EncodedLen(8192) {
		return false
	}
	der, e := base64.StdEncoding.Strict().DecodeString(w.CADER)
	if e != nil || len(der) < 1 || len(der) > 8192 || base64.StdEncoding.EncodeToString(der) != w.CADER {
		return false
	}
	// Reuse the admitted exact signing-secret shape. This creates no secret,
	// reservation, Seal permission or native binding; the transient frame is private.
	_, e = secretformat.EncodeSigning(secretformat.IAMSigning, w.SecretAccessKey)
	return e == nil
}

// ParseProfile admits flat versioned bytes only; it is not a native receipt.
func ParseProfile(b []byte) (*Profile, error) {
	if len(b) < 1 || len(b) > MaxProfileBytes || !utf8.Valid(b) {
		return nil, ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, ErrProtocol
	}
	w := profileWire{}
	fields := map[string]*string{"format": &w.Format, "environment_id": &w.EnvironmentID, "account": &w.Account, "region": &w.Region, "iam_endpoint": &w.IAMEndpoint, "sts_endpoint": &w.STSEndpoint, "ca_der": &w.CADER, "access_key_id": &w.AccessKeyID, "secret_access_key": &w.SecretAccessKey}
	seen := make(map[string]bool, 10)
	for d.More() {
		key, e := d.Token()
		name, ok := key.(string)
		if e != nil || !ok || seen[name] {
			return nil, ErrProtocol
		}
		seen[name] = true
		value, e := d.Token()
		if e != nil {
			return nil, ErrProtocol
		}
		if name == "version" {
			n, ok := value.(json.Number)
			if !ok || n != "1" {
				return nil, ErrProtocol
			}
			w.Version = 1
			continue
		}
		target, ok := fields[name]
		if !ok {
			return nil, ErrProtocol
		}
		v, ok := value.(string)
		if !ok {
			return nil, ErrProtocol
		}
		*target = v
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') || len(seen) != 10 {
		return nil, ErrProtocol
	}
	if _, e = d.Token(); e != io.EOF || !validProfile(w) {
		return nil, ErrProtocol
	}
	p := &Profile{wire: w, valid: true}
	canonical, err := p.Marshal()
	if err != nil || !bytes.Equal(canonical, b) {
		return nil, ErrProtocol
	}
	return p, nil
}
func (p *Profile) Marshal() ([]byte, error) {
	if p == nil || !p.valid {
		return nil, ErrProtocol
	}
	b, e := json.Marshal(p.wire)
	if e != nil || len(b)+1 > MaxProfileBytes {
		return nil, ErrProtocol
	}
	return append(b, '\n'), nil
}

// CheckConfig compares metadata only, without opening either profile or config.
func (p *Profile) CheckConfig(c *durableconfig.Config) error {
	v, e := c.Values()
	if e != nil || p == nil || !p.valid || p.wire.Account != v.AccountID || p.wire.IAMEndpoint != endpoint(v.Listen.IAMPort) || p.wire.STSEndpoint != endpoint(v.Listen.STSPort) {
		return ErrProtocol
	}
	return nil
}

func nonzeroID(s string) bool {
	if len(s) != 32 {
		return false
	}
	raw, e := hex.DecodeString(s)
	return e == nil && hex.EncodeToString(raw) == s && !bytes.Equal(raw, make([]byte, 16))
}
func account(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
