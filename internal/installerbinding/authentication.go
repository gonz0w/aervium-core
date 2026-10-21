// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"bytes"
	"crypto/sha256"
	"strings"
)

// MaxAuthenticationBytes bounds each complete supplied authentication source.
const MaxAuthenticationBytes = 64 * 1024

// CheckAuthenticationSources compares complete supplied bytes with independently
// expected provenance. It accepts only the documented literal local/peer subset;
// unsupported PostgreSQL syntax refuses, even after the selected rule. The bytes
// must come from separately held native sources. This method opens nothing and
// cannot prove that a server loaded these files or retained their custody.
func (p *Plan) CheckAuthenticationSources(expected Provenance, hba, ident []byte) error {
	r, err := p.Route()
	if err != nil || !p.provenance(expected) {
		return ErrBinding
	}
	for _, source := range []struct {
		bytes []byte
		want  Source
		rule  string
		hba   bool
	}{{hba, expected.HBA, r.HBARule, true}, {ident, expected.Ident, r.IdentRule, false}} {
		line, ok := authenticationSource(source.bytes, source.rule, r.Database, source.hba)
		if !ok || line != source.want.Line || sha256.Sum256(source.bytes) != source.want.SHA256 {
			return ErrBinding
		}
	}
	return nil
}

func authenticationSource(b []byte, selected, database string, hba bool) (uint32, bool) {
	if len(b) == 0 || len(b) > MaxAuthenticationBytes || b[len(b)-1] != '\n' || bytes.Count(b, []byte{'\n'}) > 4096 {
		return 0, false
	}
	for _, c := range b {
		// Reject continuations everywhere, including comment lines. No CR, NUL,
		// alternate whitespace, non-ASCII or escaped/expanded token semantics.
		if c == '\\' || c != '\n' && c != '\t' && (c < 0x20 || c > 0x7e) {
			return 0, false
		}
	}
	var found uint32
	for i, line := range strings.Split(string(b[:len(b)-1]), "\n") {
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if line+"\n" == selected {
			if found != 0 {
				return 0, false
			}
			found = uint32(i + 1) // bounded by the physical LF count above
			continue
		}
		fields := strings.Fields(line)
		if hba {
			if len(fields) != 5 || fields[0] != "local" || fields[3] != "peer" || !strings.HasPrefix(fields[4], "map=") {
				return 0, false
			}
			db, dbOK := hbaLiteral(fields[1])
			user, userOK := hbaLiteral(fields[2])
			m := strings.TrimPrefix(fields[4], "map=")
			if !dbOK || !userOK || !authenticationName(m) || m == peerMap || db == database && user == administrator {
				return 0, false
			}
		} else {
			if len(fields) != 3 {
				return 0, false
			}
			for _, field := range fields {
				if !authenticationName(field) || selector(field) {
					return 0, false
				}
			}
			if fields[0] == peerMap || fields[0] == "include" || fields[0] == "include_if_exists" || fields[0] == "include_dir" {
				return 0, false
			}
		}
	}
	return found, found != 0
}

func hbaLiteral(s string) (string, bool) {
	quoted := len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"'
	if quoted {
		s = s[1 : len(s)-1]
	}
	return s, authenticationName(s) && (quoted || !selector(s))
}

func selector(s string) bool {
	switch s {
	case "all", "sameuser", "samerole", "samegroup", "replication":
		return true
	}
	return false
}

func authenticationName(s string) bool {
	if len(s) < 1 || len(s) > 63 || !asciiLetter(s[0]) && s[0] != '_' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !asciiLetter(s[i]) && (s[i] < '0' || s[i] > '9') && s[i] != '_' {
			return false
		}
	}
	return true
}

func asciiLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
