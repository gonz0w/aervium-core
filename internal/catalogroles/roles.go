// SPDX-License-Identifier: BSD-3-Clause

// Package catalogroles evaluates only the admitted disposable four-role slice.
// It does not open/prepare a native session, bound a driver's transport memory,
// authenticate peers, fence shared-catalog changes or authorize runtime startup.
package catalogroles

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

var (
	ErrObservation = errors.New("invalid protected-role observation")
	ErrQuery       = errors.New("protected-role query incomplete")
	ErrCleanup     = errors.New("protected-role cleanup unconfirmed")
)

// These exact SQL bytes come from the admitted role-slice contract. Query order
// is context/target, roles, memberships, settings; no caller SQL is accepted.
//
//go:embed queries/r00.sql
var contextQuery string

//go:embed queries/r01.sql
var rolesQuery string

//go:embed queries/r02.sql
var membershipsQuery string

//go:embed queries/r03.sql
var settingsQuery string

// Rows is a synchronous, exclusively held result stream. Scan must populate all
// destinations with database/sql-style string, bool, int64 or nil values. It must
// not coerce NULL to a valid value. Close returning nil confirms result-worker
// cleanup; an adapter must not return early while an owned worker is still live.
// Driver allocation, packet/field limits and native behavior require qualification.
type Rows interface {
	Columns() ([]string, error)
	Next() bool
	Scan(...any) error
	Err() error
	Close() error
}

// Session is supplied by a trusted fixture backend already holding one prepared
// read-only repeatable-read transaction, pinned settings and target custody. Query
// must honor the shared attempt context without releasing live resources. Even on
// error, any returned Rows remains owned and must be closed. Close synchronously
// confirms all transaction/worker/connection cleanup. On Close error the caller
// must retain custody and treat the backend as terminally failed, never replay it.
// This package provides no adapter or proof of those native preconditions.
type Session interface {
	Query(context.Context, string) (Rows, error)
	Close() error
}

// Result is a detached partial role-slice artifact, never a complete catalog
// projection or admitted expected profile. Every error returns its zero value.
type Result struct {
	Bytes  []byte
	SHA256 [32]byte
}

const (
	attemptBudget = 5 * time.Second
	profile       = "pg18.6-initial-four-role-v1"
	// These are exact source-derived limits of the one accepted semantic artifact,
	// independently counted/encoded in tests. They are not native transport/RSS
	// limits or the full catalog descriptor's measured bounds.
	artifactBytes = 1005
	artifactNodes = 103
	stringBytes   = 28
)

var names = [...]string{
	"aervium_bookkeeping_executor", "aervium_migrator",
	"aervium_runtime", "aervium_storage_owner",
}
var contextColumns = []string{"peer", "identity_equal", "target_equal", "version_equal", "target_count"}
var roleColumns = []string{
	"name", "superuser", "inherit", "create_role", "create_database", "login",
	"replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent",
}

// Collect consumes one exclusively held Session, issuing the four fixed queries
// sequentially under one five-second attempt context (or the caller's earlier
// deadline). It always closes a non-nil session, including invalid-input paths.
// Cancellation is not cleanup: Close may keep this call blocked beyond the attempt
// deadline until the backend confirms exit. Only successful cleanup before a
// still-valid deadline permits artifact encoding. The caller retains responsibility
// for native custody, source authority, transaction preparation and sticky failure.
// Context/session interfaces must not be typed nil or used concurrently elsewhere.
func Collect(ctx context.Context, peer string, session Session) (result Result, err error) {
	if session == nil {
		return Result{}, ErrObservation
	}
	if ctx == nil || (peer != names[1] && peer != names[2]) {
		if session.Close() != nil {
			return Result{}, ErrCleanup
		}
		return Result{}, ErrObservation
	}
	attempt, cancel := context.WithTimeout(ctx, attemptBudget)
	defer cancel()
	var roles []any
	defer func() {
		if session.Close() != nil {
			err = ErrCleanup
		}
		if err == nil && attempt.Err() != nil {
			err = ErrQuery
		}
		if err == nil {
			result, err = encode(roles)
			if attempt.Err() != nil {
				err = ErrQuery
			}
		}
		if err != nil {
			result = Result{}
		}
	}()
	if err = visit(attempt, session, contextQuery, contextColumns, func(rows Rows) error {
		if !rows.Next() {
			return ErrObservation
		}
		cells, scanErr := scan(rows, len(contextColumns))
		if scanErr != nil {
			return scanErr
		}
		if !text(cells[0], peer) || !flag(cells[1], true) || !flag(cells[2], true) ||
			!flag(cells[3], true) || !integer(cells[4], 1) || rows.Next() {
			return ErrObservation
		}
		return nil
	}); err != nil {
		return
	}
	found := make(map[string][]any, len(names))
	if err = visit(attempt, session, rolesQuery, roleColumns, func(rows Rows) error {
		for count := 0; rows.Next(); count++ {
			if count >= len(names) {
				return ErrObservation // The fifth row is never scanned or accepted.
			}
			cells, scanErr := scan(rows, len(roleColumns))
			if scanErr != nil {
				return scanErr
			}
			name, ok := cells[0].(string)
			if !ok || len(name) > stringBytes || !known(name) || found[name] != nil {
				return ErrObservation
			}
			for _, column := range []int{1, 2, 3, 4, 6, 7} {
				if !flag(cells[column], false) {
					return ErrObservation
				}
			}
			if !flag(cells[5], name == names[1] || name == names[2]) ||
				!integer(cells[8], -1) || !flag(cells[9], true) || !flag(cells[10], true) {
				return ErrObservation
			}
			found[name] = cells
		}
		if len(found) != len(names) {
			return ErrObservation
		}
		return nil
	}); err != nil {
		return
	}
	for _, denial := range []struct {
		query, column string
	}{{membershipsQuery, "forbidden_membership"}, {settingsQuery, "forbidden_setting"}} {
		if err = visit(attempt, session, denial.query, []string{denial.column}, func(rows Rows) error {
			if rows.Next() {
				return ErrObservation // Any row rejects; no forbidden value is read.
			}
			return nil
		}); err != nil {
			return
		}
	}
	roles = make([]any, 0, len(names))
	for _, name := range names {
		// All wire fields were independently checked; these explicit nulls are
		// allowed only after true absence predicates, never from a missing cell.
		roles = append(roles, map[string]any{
			"name": name, "superuser": false, "inherit": false, "create_role": false,
			"create_database": false, "login": name == names[1] || name == names[2],
			"replication": false, "bypass_rls": false, "connection_limit": int64(-1),
			"valid_until": nil, "configuration": nil,
		})
	}
	return
}

func visit(ctx context.Context, session Session, sql string, columns []string, consume func(Rows) error) (err error) {
	if ctx.Err() != nil {
		return ErrQuery
	}
	rows, queryErr := session.Query(ctx, sql)
	if rows != nil {
		defer func() {
			iterationErr := rows.Err()
			if rows.Close() != nil {
				err = ErrCleanup
			} else if err != ErrCleanup && (iterationErr != nil || rows.Err() != nil || ctx.Err() != nil) {
				err = ErrQuery
			}
		}()
	}
	if queryErr != nil || rows == nil {
		return ErrQuery
	}
	observed, columnErr := rows.Columns()
	if columnErr != nil {
		return ErrQuery
	}
	if len(observed) != len(columns) {
		return ErrObservation
	}
	for index, column := range columns {
		if !text(observed[index], column) {
			return ErrObservation
		}
	}
	return consume(rows)
}

func scan(rows Rows, count int) ([]any, error) {
	cells := make([]any, count) // count is one of the fixed, checked query arities.
	destinations := make([]any, count)
	for index := range cells {
		destinations[index] = &cells[index]
	}
	if rows.Scan(destinations...) != nil {
		return nil, ErrQuery
	}
	return cells, nil
}

func known(name string) bool {
	for _, expected := range names {
		if name == expected {
			return true
		}
	}
	return false
}

func text(value any, expected string) bool {
	s, ok := value.(string)
	return ok && len(s) <= stringBytes && s == expected
}

func flag(value any, expected bool) bool {
	v, ok := value.(bool)
	return ok && v == expected
}

func integer(value any, expected int64) bool {
	v, ok := value.(int64)
	return ok && v == expected
}

func encode(roles []any) (Result, error) {
	limits := catalogbytes.Limits{Bytes: artifactBytes, Depth: 4, Nodes: artifactNodes, Container: 11, String: stringBytes}
	encoded, err := catalogbytes.Encode(map[string]any{
		"role_slice_contract": int64(1), "profile": profile, "roles": roles,
		"memberships": []any{}, "settings": []any{},
	}, limits)
	if err != nil {
		return Result{}, ErrObservation
	}
	digest, err := catalogbytes.Digest(encoded, limits)
	if err != nil {
		return Result{}, ErrObservation
	}
	return Result{Bytes: encoded, SHA256: digest}, nil
}
