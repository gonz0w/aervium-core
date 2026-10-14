// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

// These private comparison components provide no installed-file, kernel,
// process, transport, measurement or VM authority. No executable calls them.
// Expected digests must eventually come from independently reviewed receipts
// and retained resources, never from these observed/decoded values.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

var errInstalled = errors.New("invalid installed catalog comparison")

var (
	installedBundleLimits    = catalogbytes.Limits{Bytes: 16384, Depth: 5, Nodes: 256, Container: 16, String: 128}
	installedSeedLimits      = catalogbytes.Limits{Bytes: 16384, Depth: 6, Nodes: 512, Container: 16, String: 256}
	installedTargetLimits    = catalogbytes.Limits{Bytes: 8192, Depth: 5, Nodes: 256, Container: 16, String: 128}
	installedCustodyLimits   = catalogbytes.Limits{Bytes: 32768, Depth: 4, Nodes: 2048, Container: 64, String: 256}
	installedAdmissionLimits = catalogbytes.Limits{Bytes: 512, Depth: 2, Nodes: 16, Container: 6, String: 64}
	installedCandidateLimits = catalogbytes.Limits{Bytes: 2048, Depth: 5, Nodes: 128, Container: 11, String: 64}
	installedSliceLimits     = catalogbytes.Limits{Bytes: 1005, Depth: 4, Nodes: 103, Container: 11, String: 28}
)

// Scan the entire grammar and all budgets with indices and bounded stack only,
// BEFORE a JSON decoder allocates strings/maps/slices. Installed formats have
// no escaped strings, unlike the more general catalog byte grammar. Keys must
// already be strictly ordered, so duplicates reject without an allocated set.
type installedScanner struct {
	b        []byte
	i, nodes int
	l        catalogbytes.Limits
}

func installedObject(b []byte, l catalogbytes.Limits) (map[string]any, error) {
	if len(b) < 3 || len(b) > l.Bytes || b[len(b)-1] != '\n' {
		return nil, errInstalled
	}
	s := installedScanner{b: b[:len(b)-1], l: l}
	if !s.value(1) || s.i != len(s.b) || b[0] != '{' {
		return nil, errInstalled
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var obj map[string]any
	if d.Decode(&obj) != nil || obj == nil {
		return nil, errInstalled
	}
	return obj, nil
}

func (s *installedScanner) node(depth int) bool {
	if depth > s.l.Depth || s.nodes >= s.l.Nodes {
		return false
	}
	s.nodes++
	return true
}
func (s *installedScanner) text() ([]byte, bool) {
	if s.i >= len(s.b) || s.b[s.i] != '"' {
		return nil, false
	}
	s.i++
	start := s.i
	for s.i < len(s.b) && s.b[s.i] != '"' {
		c := s.b[s.i]
		if c < 32 || c > 126 || c == '\\' || s.i-start >= s.l.String {
			return nil, false
		}
		s.i++
	}
	if s.i == len(s.b) {
		return nil, false
	}
	end := s.i
	s.i++
	return s.b[start:end], true
}
func (s *installedScanner) take(c byte) bool {
	if s.i >= len(s.b) || s.b[s.i] != c {
		return false
	}
	s.i++
	return true
}
func (s *installedScanner) value(depth int) bool {
	if !s.node(depth) || s.i >= len(s.b) {
		return false
	}
	switch s.b[s.i] {
	case '"':
		_, ok := s.text()
		return ok
	case '{':
		s.i++
		if s.take('}') {
			return true
		}
		var prior []byte
		for count := 0; ; count++ {
			if count >= s.l.Container || !s.node(depth+1) {
				return false
			}
			key, ok := s.text()
			if !ok || prior != nil && bytes.Compare(prior, key) >= 0 || !s.take(':') {
				return false
			}
			prior = key
			if !s.value(depth + 1) {
				return false
			}
			if s.take('}') {
				return true
			}
			if !s.take(',') {
				return false
			}
		}
	case '[':
		s.i++
		if s.take(']') {
			return true
		}
		for count := 0; ; count++ {
			if count >= s.l.Container || !s.value(depth+1) {
				return false
			}
			if s.take(']') {
				return true
			}
			if !s.take(',') {
				return false
			}
		}
	case 'n', 't', 'f':
		word := "null"
		if s.b[s.i] == 't' {
			word = "true"
		} else if s.b[s.i] == 'f' {
			word = "false"
		}
		if len(s.b)-s.i < len(word) || string(s.b[s.i:s.i+len(word)]) != word {
			return false
		}
		s.i += len(word)
		return true
	default:
		start := s.i
		_ = s.take('-')
		first := s.i
		for s.i < len(s.b) && s.b[s.i] >= '0' && s.b[s.i] <= '9' {
			s.i++
			if s.i-start > 20 {
				return false
			}
		}
		if s.i == first || s.b[first] == '0' && (s.i-first != 1 || first != start) {
			return false
		}
		_, err := strconv.ParseInt(string(s.b[start:s.i]), 10, 64)
		return err == nil
	}
}

func installedKeys(m map[string]any, names ...string) bool {
	if m == nil || len(m) != len(names) {
		return false
	}
	for _, k := range names {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}
func installedMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func installedText(v any) string        { s, _ := v.(string); return s }
func installedInt(v any, min, max int64) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, e := strconv.ParseInt(string(n), 10, 64)
	return i, e == nil && i >= min && i <= max
}
func installedEquals(v any, n int64) bool       { i, ok := installedInt(v, n, n); return ok && i == n }
func installedHash(b []byte) string             { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func installedPinned(b []byte, pin string) bool { return fixedHex(pin, 64) && installedHash(b) == pin }
func installedHashes(m map[string]any, names ...string) bool {
	for _, name := range names {
		if !fixedHex(installedText(m[name]), 64) {
			return false
		}
	}
	return true
}

const installedSocket = "/var/run/aervium-schema-fixture/.s.PGSQL.55434"
const installedPGData = "/var/db/aervium-schema-fixture"
const installedWorkerHash = "c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603"

var installedToolNames = [...]string{"controller", "owner", "observer", "worker", "launch_env"}
var installedToolPaths = [...]string{
	"/usr/local/libexec/aervium-schema-role-controller-v1",
	"/usr/local/libexec/aervium-schema-role-owner-v1",
	"/usr/local/libexec/aervium-schema-role-observer-v1",
	"/usr/local/libexec/aervium-schema-role-worker-v1", "/usr/bin/env",
}

type installedTool struct {
	path, sha, receipt string
	bytes              int64
}
type installedBundle struct {
	digest, candidate, packet, observer, dependency, inventory, notices string
	tools                                                               [5]installedTool
}

func (installedBundle) String() string     { return "[installed bundle comparison redacted]" }
func (v installedBundle) GoString() string { return v.String() }

func parseInstalledBundle(b []byte, pin string) (installedBundle, error) {
	m, e := installedObject(b, installedBundleLimits)
	if e != nil || !installedPinned(b, pin) || !installedKeys(m, "format", "version", "candidate", "go", "target", "tools", "packet_profile_sha256", "observer_budget_sha256", "dependency_receipt_sha256", "source_inventory_sha256", "notices_sha256") || installedText(m["format"]) != "aervium-catalog-launch" || !installedEquals(m["version"], 1) || !fixedHex(installedText(m["candidate"]), 40) || installedText(m["go"]) != "1.27.2" || installedText(m["target"]) != "freebsd/amd64" || !installedHashes(m, "packet_profile_sha256", "observer_budget_sha256", "dependency_receipt_sha256", "source_inventory_sha256", "notices_sha256") {
		return installedBundle{}, errInstalled
	}
	t := installedMap(m["tools"])
	if !installedKeys(t, installedToolNames[:]...) {
		return installedBundle{}, errInstalled
	}
	r := installedBundle{digest: pin, candidate: installedText(m["candidate"]), packet: installedText(m["packet_profile_sha256"]), observer: installedText(m["observer_budget_sha256"]), dependency: installedText(m["dependency_receipt_sha256"]), inventory: installedText(m["source_inventory_sha256"]), notices: installedText(m["notices_sha256"])}
	for i, name := range installedToolNames {
		row := installedMap(t[name])
		n, ok := installedInt(row["bytes"], 1, 33554432)
		if !ok || !installedKeys(row, "path", "bytes", "sha256", "source_receipt_sha256") || installedText(row["path"]) != installedToolPaths[i] || !installedHashes(row, "sha256", "source_receipt_sha256") {
			return installedBundle{}, errInstalled
		}
		r.tools[i] = installedTool{path: installedToolPaths[i], bytes: n, sha: installedText(row["sha256"]), receipt: installedText(row["source_receipt_sha256"])}
	}
	if r.tools[3].bytes != 14323979 || r.tools[3].sha != installedWorkerHash {
		return installedBundle{}, errInstalled
	}
	return r, nil
}
