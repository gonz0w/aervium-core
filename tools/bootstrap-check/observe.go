// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"io"
	"strconv"
	"strings"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	op "github.com/gonz0w/aervium-core/internal/operatorprotocol"
)

const maxObservationBytes = 4096

// This developer fixture contains only synthetic observations. No identifier
// is used as a path or to look up an account, key or profile.
func observe(config *durableconfig.Config, path string) (op.Classification, error) {
	v, err := config.Values()
	if err != nil {
		return "", op.ErrProtocol
	}
	file, err := openDetached(path, maxObservationBytes)
	if err != nil {
		return "", op.ErrProtocol
	}
	data, err := io.ReadAll(io.LimitReader(file, maxObservationBytes+1))
	closed := file.Close()
	if err != nil || closed != nil || len(data) > maxObservationBytes {
		return "", op.ErrProtocol
	}
	s := op.Snapshot{ExpectedAccountID: v.AccountID}
	fields := map[string]any{
		"expected_environment_id": &s.ExpectedEnvironmentID, "environment_id": &s.EnvironmentID,
		"account_id": &s.AccountID, "expected_key_id": &s.ExpectedKeyID, "key_id": &s.KeyID,
		"installation": &s.Installation, "bindings": &s.Bindings, "catalog": &s.Catalog,
		"key": &s.Key, "registration": &s.Registration, "account": &s.Account, "profile": &s.Profile,
		"lifetime_count": &s.LifetimeCount, "attempt_rows": &s.AttemptRows, "attempt_count": &s.AttemptCount,
		"watermark_seconds": &s.WatermarkSeconds, "watermark_nanoseconds": &s.WatermarkNanoseconds,
		"retained_failure": &s.RetainedFailure, "cleanup_confirmed": &s.CleanupConfirmed,
	}
	// Require each field once, including explicit false and zero observations.
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok || !assign(fields[name], value) {
			return "", op.ErrProtocol
		}
		delete(fields, name)
	}
	if len(fields) != 0 {
		return "", op.ErrProtocol
	}
	return op.ClassifyFirstProvision(s)
}

func assign(dst any, value string) bool {
	switch p := dst.(type) {
	case *op.Presence:
		v, ok := map[string]op.Presence{"absent": op.Absent, "complete": op.Complete, "invalid": op.Invalid, "unknown": op.Unknown}[value]
		*p = v
		return ok
	case *string:
		*p = value
		return true
	case *bool:
		*p = value == "true"
		return value == "true" || value == "false"
	case *uint32:
		n, err := strconv.ParseUint(value, 10, 32)
		*p = uint32(n)
		return err == nil
	case *uint64:
		n, err := strconv.ParseUint(value, 10, 64)
		*p = n
		return err == nil
	case *int64:
		n, err := strconv.ParseInt(value, 10, 64)
		*p = n
		return err == nil
	default:
		return false
	}
}
