// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// These synchronous consumers do not own/close the supplied reader, start
// goroutines, fabricate EOF or return early from a blocked Read on cancellation.
// A future concrete caller must hold its reader/transport/process and configure
// real native deadlines. Timeout checks below grant no I/O/Wait/teardown proof.
// A candidate is always provisional, even after complete byte-stream validation.
type installedAdmission struct {
	fixture, bundle, seed string
	deadline              int64
}

func (installedAdmission) String() string     { return "[installed admission comparison redacted]" }
func (v installedAdmission) GoString() string { return v.String() }

func parseInstalledAdmission(b []byte, fixture string, bundle installedBundle, seed installedSeed) (installedAdmission, error) {
	m, e := installedObject(b, installedAdmissionLimits)
	n, ok := installedInt(m["deadline_unix_ns"], 1, 9223372036854775807)
	if e != nil || !ok || !fixedHex(fixture, 32) || !fixedHex(bundle.digest, 64) || !fixedHex(seed.digest, 64) || seed.bundle != bundle.digest || !installedKeys(m, "kind", "version", "fixture_id", "launch_manifest_sha256", "seed_sha256", "deadline_unix_ns") || installedText(m["kind"]) != "fixture_admit" || !installedEquals(m["version"], 1) || installedText(m["fixture_id"]) != fixture || installedText(m["launch_manifest_sha256"]) != bundle.digest || installedText(m["seed_sha256"]) != seed.digest {
		return installedAdmission{}, errInstalled
	}
	return installedAdmission{fixture: fixture, bundle: bundle.digest, seed: seed.digest, deadline: n}, nil
}

func installedWindow(ctx context.Context, budget time.Duration) (time.Time, bool) {
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, false
	}
	d, ok := ctx.Deadline()
	if !ok || !time.Now().Before(d) {
		return time.Time{}, false
	}
	local := time.Now().Add(budget)
	if local.Before(d) {
		d = local
	}
	return d, true
}
func installedLive(ctx context.Context, d time.Time) bool {
	return ctx != nil && ctx.Err() == nil && time.Now().Before(d)
}

// Fixed storage and conservative counting include LF. A read carrying bytes and
// an error is never mistaken for success, except natural EOF after its bytes.
// Zero-progress/malformed Read contracts fail instead of busy-spinning.
func installedReadFrames(ctx context.Context, input io.Reader, deadline time.Time, frameCap, countCap int, visit func([]byte, int) error) error {
	if input == nil || frameCap < 1 || frameCap > 2048 || countCap < 1 || countCap > 2 || visit == nil {
		return errInstalled
	}
	var scratch [256]byte
	var frame [2048]byte
	size, total, count := 0, 0, 0
	for {
		if !installedLive(ctx, deadline) {
			return errInstalled
		}
		n, e := input.Read(scratch[:])
		if !installedLive(ctx, deadline) || n < 0 || n > len(scratch) || n == 0 && e == nil || e != nil && e != io.EOF {
			return errInstalled
		}
		for _, c := range scratch[:n] {
			if count >= countCap || size >= frameCap || total >= frameCap*countCap {
				return errInstalled
			}
			frame[size] = c
			size++
			total++
			if c == '\n' {
				if visit(frame[:size], count) != nil || !installedLive(ctx, deadline) {
					return errInstalled
				}
				count++
				size = 0
			}
		}
		if e == io.EOF {
			if size != 0 || count != countCap || !installedLive(ctx, deadline) {
				return errInstalled
			}
			return nil
		}
	}
}

func readInstalledAdmission(ctx context.Context, input io.Reader, fixture string, bundle installedBundle, seed installedSeed) (installedAdmission, error) {
	d, ok := installedWindow(ctx, time.Second)
	if !ok {
		return installedAdmission{}, errInstalled
	}
	var result installedAdmission
	e := installedReadFrames(ctx, input, d, 512, 1, func(b []byte, _ int) error {
		r, err := parseInstalledAdmission(b, fixture, bundle, seed)
		if err != nil || !time.Now().Before(time.Unix(0, r.deadline)) {
			return errInstalled
		}
		result = r
		// Serialized wall time can only tighten the existing local deadline. The
		// original context/wall is still held through the required clean EOF.
		if earlier := time.Unix(0, r.deadline); earlier.Before(d) {
			d = earlier
		}
		return nil
	})
	// installedReadFrames received its original monotonic deadline by value;
	// additionally enforce the tightened serialized bound after EOF. It cannot
	// renew either timer or prematurely join a blocked reader.
	if e != nil || !installedLive(ctx, d) {
		return installedAdmission{}, errInstalled
	}
	return result, nil
}

func installedNormalize(v any) any {
	switch v := v.(type) {
	case json.Number:
		n, _ := v.Int64()
		return n // strict preflight already checked every number
	case []any:
		r := make([]any, len(v))
		for i, child := range v {
			r[i] = installedNormalize(child)
		}
		return r
	case map[string]any:
		r := make(map[string]any, len(v))
		for k, child := range v {
			r[k] = installedNormalize(child)
		}
		return r
	default:
		return v
	}
}

func parseInstalledCandidate(b []byte, peer string) (catalogroles.Result, error) {
	m, e := installedObject(b, installedCandidateLimits)
	if e != nil || peer != "runtime" && peer != "migrator" || !installedKeys(m, "kind", "peer", "sha256", "slice") || installedText(m["kind"]) != "candidate" || installedText(m["peer"]) != peer || !installedHashes(m, "sha256") {
		return catalogroles.Result{}, errInstalled
	}
	s := installedMap(m["slice"])
	if !installedKeys(s, "memberships", "profile", "role_slice_contract", "roles", "settings") || installedText(s["profile"]) != "pg18.6-initial-four-role-v1" || !installedEquals(s["role_slice_contract"], 1) {
		return catalogroles.Result{}, errInstalled
	}
	for _, name := range []string{"memberships", "settings"} {
		a, ok := s[name].([]any)
		if !ok || len(a) != 0 {
			return catalogroles.Result{}, errInstalled
		}
	}
	roles, ok := s["roles"].([]any)
	if !ok || len(roles) != 4 {
		return catalogroles.Result{}, errInstalled
	}
	names := [...]string{"aervium_bookkeeping_executor", "aervium_migrator", "aervium_runtime", "aervium_storage_owner"}
	for i, role := range roles {
		r := installedMap(role)
		if !installedKeys(r, "name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until", "configuration") || installedText(r["name"]) != names[i] || !installedEquals(r["connection_limit"], -1) || r["valid_until"] != nil || r["configuration"] != nil {
			return catalogroles.Result{}, errInstalled
		}
		for _, key := range []string{"superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls"} {
			flag, ok := r[key].(bool)
			if !ok || flag != (key == "login" && (i == 1 || i == 2)) {
				return catalogroles.Result{}, errInstalled
			}
		}
	}
	inner, err := catalogbytes.Encode(installedNormalize(s), installedSliceLimits)
	if err != nil || !installedPinned(inner, installedText(m["sha256"])) {
		return catalogroles.Result{}, errInstalled
	}
	h, err := catalogbytes.Digest(inner, installedSliceLimits)
	if err != nil {
		return catalogroles.Result{}, errInstalled
	}
	return catalogroles.Result{Bytes: inner, SHA256: h}, nil
}

func readInstalledCandidates(ctx context.Context, input io.Reader) ([2]catalogroles.Result, error) {
	d, ok := installedWindow(ctx, 30*time.Second)
	if !ok {
		return [2]catalogroles.Result{}, errInstalled
	}
	var result [2]catalogroles.Result
	e := installedReadFrames(ctx, input, d, 2048, 2, func(b []byte, i int) error {
		peer := "runtime"
		if i == 1 {
			peer = "migrator"
		}
		r, err := parseInstalledCandidate(b, peer)
		if err != nil {
			return errInstalled
		}
		result[i] = r
		return nil
	})
	if e != nil {
		return [2]catalogroles.Result{}, errInstalled
	}
	return result, nil
}
