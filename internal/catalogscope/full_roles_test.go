// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// The partial and full readers have separate mappers. Exercise the full
// reader with literal observations independent of its role and column lists.
func fullRoleSession() *fullSourceSession {
	s := &fullSourceSession{calls: 12, rows: make([]*fakeRows, 15)}
	// Start immediately after the preceding C01 result was closed.
	s.rows[11] = &fakeRows{closes: 1}
	s.rows[12] = &fakeRows{
		names: strings.Fields("name superuser inherit create_role create_database login replication bypass_rls connection_limit valid_until_absent configuration_absent"),
		data: [][]any{
			{"aervium_runtime", false, false, false, false, true, false, false, int64(-1), true, true},
			{"aervium_storage_owner", false, false, false, false, false, false, false, int64(-1), true, true},
			{"aervium_migrator", false, false, false, false, true, false, false, int64(-1), true, true},
			{"aervium_bookkeeping_executor", false, false, false, false, false, false, false, int64(-1), true, true},
		},
	}
	s.rows[13] = &fakeRows{names: []string{"forbidden_membership"}}
	s.rows[14] = &fakeRows{names: []string{"forbidden_setting"}}
	return s
}

func TestFullPureRoleProjection(t *testing.T) {
	for _, installed := range []bool{false, true} {
		for i := 1; i <= 3; i++ {
			want, ok := catalogroles.QueryText(i)
			if !ok {
				t.Fatal("missing standalone role query")
			}
			if i == 1 {
				const limit = "r.rolconnlimit AS connection_limit"
				if strings.Count(want, limit) != 1 {
					t.Fatal("review role limit projection")
				}
				want = strings.Replace(want, limit, "r.rolconnlimit::bigint AS connection_limit", 1)
			}
			spec, ok := FullQuerySpec(11+i, installed)
			if !ok || spec.SQL != want {
				t.Fatalf("role query %d diverged in installed=%t", i, installed)
			}
		}
		s := fullRoleSession()
		s.installed = installed
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		got, err := collectFullRoles(ctx, s)
		cancel()
		if err != nil || len(got) != 4 || s.calls != 15 || s.closes != 0 {
			t.Fatal("role collection or session ownership")
		}
		for i, source := range []int{3, 2, 0, 1} {
			for j, name := range s.rows[12].names {
				if got[i][name] != s.rows[12].data[source][j] {
					t.Fatalf("role %d field %d changed", i, j)
				}
			}
		}
		for _, rows := range s.rows[12:] {
			if rows.closes != 1 {
				t.Fatal("unconfirmed result cleanup")
			}
		}
	}
}

func TestFullPureRoleRefusals(t *testing.T) {
	reject := func(s *fullSourceSession, last, scans int, want error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		got, err := collectFullRoles(ctx, s)
		cancel()
		if err != want || got != nil || s.calls != last+1 || s.closes != 0 ||
			s.rows[last].scans != scans || s.rows[last].closes != 1 {
			t.Fatalf("unexpected refusal at query %d", last)
		}
	}
	for i, row := range fullRoleSession().rows[12].data {
		for j, original := range row {
			var altered any
			switch v := original.(type) {
			case string:
				altered = "aervium_other"
			case bool:
				altered = !v
			case int64:
				altered = int64(0)
			}
			for _, value := range []any{altered, nil} {
				s := fullRoleSession()
				s.rows[12].data[i][j] = value
				reject(s, 12, 4, ErrObservation)
			}
		}
	}
	s := fullRoleSession()
	s.rows[12].data[0] = s.rows[12].data[2]
	reject(s, 12, 4, ErrObservation)
	s = fullRoleSession()
	s.rows[12].data = s.rows[12].data[:3]
	reject(s, 12, 3, ErrObservation)
	for query := 12; query <= 14; query++ {
		for _, closeFailure := range []bool{false, true} {
			s := fullRoleSession()
			rows := s.rows[query]
			scans := len(rows.data)
			rows.data = append(rows.data, []any{"private canary"})
			want := ErrObservation
			if closeFailure {
				rows.closeErr = errScopePrivate
				want = ErrCleanup
			}
			reject(s, query, scans, want)
		}
	}
}
