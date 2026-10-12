// SPDX-License-Identifier: BSD-3-Clause
package catalogroles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

const canary = "private-setting-password-name-canary"

var errPrivate = errors.New(canary)

type fakeRows struct {
	columns                []string
	values                 [][]any
	columnErr, scanErr     error
	iterationErr, closeErr error
	afterCloseErr          error
	next, scans, closes    int
	closeHook              func()
}

func (r *fakeRows) Columns() ([]string, error) { return r.columns, r.columnErr }
func (r *fakeRows) Next() bool {
	r.next++
	return r.next <= len(r.values)
}
func (r *fakeRows) Scan(destinations ...any) error {
	r.scans++
	if r.scanErr != nil {
		return r.scanErr
	}
	if r.next < 1 || r.next > len(r.values) || len(destinations) != len(r.values[r.next-1]) {
		return errPrivate
	}
	for i, value := range r.values[r.next-1] {
		*destinations[i].(*any) = value
	}
	return nil
}
func (r *fakeRows) Err() error {
	if r.closes > 0 && r.afterCloseErr != nil {
		return r.afterCloseErr
	}
	return r.iterationErr
}
func (r *fakeRows) Close() error {
	r.closes++
	if r.closeHook != nil {
		r.closeHook()
	}
	return r.closeErr
}

type fakeSession struct {
	rows      [4]*fakeRows
	queries   []string
	contexts  []context.Context
	queryErr  [4]error
	nilRows   [4]bool
	closeErr  error
	closes    int
	queryHook func(int)
	closeHook func()
}

func (s *fakeSession) Query(ctx context.Context, sql string) (Rows, error) {
	index := len(s.queries)
	if index >= len(s.rows) {
		return nil, errPrivate
	}
	// An adapter must never open a second result while the earlier one is held.
	if index > 0 && s.rows[index-1].closes != 1 {
		return nil, errPrivate
	}
	s.queries = append(s.queries, sql)
	s.contexts = append(s.contexts, ctx)
	if s.queryHook != nil {
		s.queryHook(index)
	}
	if s.nilRows[index] {
		return nil, s.queryErr[index]
	}
	return s.rows[index], s.queryErr[index]
}
func (s *fakeSession) Close() error {
	s.closes++
	if s.closeHook != nil {
		s.closeHook()
	}
	return s.closeErr
}

func clean(peer string) *fakeSession {
	s := &fakeSession{}
	s.rows[0] = &fakeRows{columns: append([]string{}, contextColumns...), values: [][]any{{peer, true, true, true, int64(1)}}}
	s.rows[1] = &fakeRows{columns: append([]string{}, roleColumns...)}
	for _, name := range names {
		s.rows[1].values = append(s.rows[1].values, []any{
			name, false, false, false, false, name == names[1] || name == names[2], false, false, int64(-1), true, true,
		})
	}
	s.rows[2] = &fakeRows{columns: []string{"forbidden_membership"}}
	s.rows[3] = &fakeRows{columns: []string{"forbidden_setting"}}
	return s
}

func reject(t *testing.T, s *fakeSession, ctx context.Context, peer string, expected error) {
	t.Helper()
	result, err := Collect(ctx, peer, s)
	if err != expected || result.Bytes != nil || result.SHA256 != [32]byte{} {
		t.Fatal("rejection did not return the expected fixed error and zero result")
	}
	if strings.Contains(err.Error(), canary) || s.closes != 1 {
		t.Fatal("error exposed input or did not close the session exactly once")
	}
	for index := range s.queries {
		if !s.nilRows[index] && s.rows[index].closes != 1 {
			t.Fatal("owned rows were not closed exactly once")
		}
	}
}

func golden(t *testing.T) ([]byte, map[string]any) {
	t.Helper()
	data, err := os.ReadFile("testdata/role-slice.json")
	if err != nil {
		t.Fatal("independent fixture unavailable")
	}
	var value map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&value) != nil {
		t.Fatal("independent fixture invalid")
	}
	return data, value
}

func TestCanonicalPartialArtifactIndependentGolden(t *testing.T) {
	expected, value := golden(t)
	var independent bytes.Buffer
	encoder := json.NewEncoder(&independent)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil || !bytes.Equal(independent.Bytes(), expected) {
		t.Fatal("independent encoder disagrees")
	}
	digest := sha256.Sum256(expected)
	if hex.EncodeToString(digest[:]) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
		t.Fatal("independent Python SHA-256 golden disagrees")
	}
	for _, peer := range []string{"aervium_runtime", "aervium_migrator"} {
		// Exercise every discovery order, without changing ordered semantic fields.
		var permute func([]int, []int)
		permute = func(order, remaining []int) {
			if len(remaining) > 0 {
				for i, v := range remaining {
					next := append([]int{}, remaining[:i]...)
					next = append(next, remaining[i+1:]...)
					permute(append(append([]int{}, order...), v), next)
				}
				return
			}
			s := clean(peer)
			original := append([][]any{}, s.rows[1].values...)
			for i, index := range order {
				s.rows[1].values[i] = original[index]
			}
			result, err := Collect(context.Background(), peer, s)
			if err != nil || !bytes.Equal(result.Bytes, expected) || result.SHA256 != digest || s.closes != 1 || len(s.queries) != 4 {
				t.Fatal("clean permuted collection differs from independent artifact")
			}
			for index, row := range s.rows {
				if row.closes != 1 || s.queries[index] != []string{contextQuery, rolesQuery, membershipsQuery, settingsQuery}[index] {
					t.Fatal("query order or sequential cleanup differs")
				}
			}
			s.rows[1].values[0][0] = canary
			if !bytes.Equal(result.Bytes, expected) {
				t.Fatal("output retained input storage")
			}
		}
		permute(nil, []int{0, 1, 2, 3})
	}
}

func TestContextAndRoleObservationFaults(t *testing.T) {
	for col := range contextColumns {
		for _, value := range []any{nil, canary, int(1), float64(1), false} {
			s := clean("aervium_runtime")
			s.rows[0].values[0][col] = value
			reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
		}
	}
	for _, value := range []any{"aervium_migrator", "AERVIUM_RUNTIME", "", strings.Repeat("x", 1024), []byte("aervium_runtime")} {
		s := clean("aervium_runtime")
		s.rows[0].values[0][0] = value
		reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
	}
	for _, count := range []int64{0, 2, -1} {
		s := clean("aervium_runtime")
		s.rows[0].values[0][4] = count
		reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
	}
	for _, size := range []int{0, 2} {
		s := clean("aervium_runtime")
		if size == 0 {
			s.rows[0].values = nil
		} else {
			s.rows[0].values = append(s.rows[0].values, s.rows[0].values[0])
		}
		reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
	}
	for role := range names {
		for column := 1; column <= 10; column++ {
			s := clean("aervium_runtime")
			value := s.rows[1].values[role][column]
			if boolean, ok := value.(bool); ok {
				s.rows[1].values[role][column] = !boolean
			} else {
				s.rows[1].values[role][column] = int64(0)
			}
			reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
			for _, invalid := range []any{nil, canary, int(-1), float64(-1)} {
				s = clean("aervium_runtime")
				s.rows[1].values[role][column] = invalid
				reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
			}
		}
		for _, invalid := range []any{nil, canary, "AERVIUM_RUNTIME", strings.Repeat("x", 1024), []byte(names[role])} {
			s := clean("aervium_runtime")
			s.rows[1].values[role][0] = invalid
			reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
		}
	}
	for _, fault := range []string{"missing", "duplicate", "substitution", "overflow"} {
		s := clean("aervium_runtime")
		switch fault {
		case "missing":
			s.rows[1].values = s.rows[1].values[:3]
		case "duplicate":
			s.rows[1].values[3] = s.rows[1].values[0]
		case "substitution":
			s.rows[1].values[3][0] = "aervium_other"
		case "overflow":
			s.rows[1].values = append(s.rows[1].values, []any{canary})
		}
		reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
		if s.rows[1].scans > 4 {
			t.Fatal("overflow row was scanned")
		}
	}
}

func TestColumnsAndForbiddenInventories(t *testing.T) {
	for query := 0; query < 4; query++ {
		for _, fault := range []string{"unknown", "missing", "extra", "duplicate", "order"} {
			s := clean("aervium_runtime")
			columns := s.rows[query].columns
			switch fault {
			case "unknown":
				columns[0] = canary
			case "missing":
				columns = columns[1:]
			case "extra":
				columns = append(columns, canary)
			case "duplicate":
				columns = append(columns, columns[0])
			case "order":
				if len(columns) > 1 {
					columns[0], columns[1] = columns[1], columns[0]
				} else {
					columns[0] = canary
				}
			}
			s.rows[query].columns = columns
			reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
		}
	}
	for _, query := range []int{2, 3} {
		for _, value := range []any{true, false, nil, canary} {
			s := clean("aervium_runtime")
			s.rows[query].values = [][]any{{value}}
			reject(t, s, context.Background(), "aervium_runtime", ErrObservation)
			if s.rows[query].scans != 0 {
				t.Fatal("forbidden membership/setting value was read")
			}
		}
	}
}

func TestQueryRowAndSessionFailures(t *testing.T) {
	for query := 0; query < 4; query++ {
		for _, fault := range []string{"nil-rows", "query", "query-with-rows", "columns", "scan", "iteration", "after-close"} {
			s := clean("aervium_runtime")
			switch fault {
			case "nil-rows":
				s.nilRows[query] = true
			case "query":
				s.nilRows[query], s.queryErr[query] = true, errPrivate
			case "query-with-rows":
				s.queryErr[query] = errPrivate
			case "columns":
				s.rows[query].columnErr = errPrivate
			case "scan":
				if query > 1 {
					continue // Denial probes never scan a forbidden value.
				}
				s.rows[query].scanErr = errPrivate
			case "iteration":
				s.rows[query].iterationErr = errPrivate
			case "after-close":
				s.rows[query].afterCloseErr = errPrivate
			}
			reject(t, s, context.Background(), "aervium_runtime", ErrQuery)
			if len(s.queries) != query+1 {
				t.Fatal("query error was replayed or allowed later work")
			}
		}
	}
}

func TestSharedDeadlineAndConfirmedCleanup(t *testing.T) {
	s := clean("aervium_runtime")
	start := time.Now()
	if _, err := Collect(context.Background(), "aervium_runtime", s); err != nil {
		t.Fatal("clean attempt failed")
	}
	finished := time.Now()
	for _, ctx := range s.contexts {
		deadline, ok := ctx.Deadline()
		if ctx != s.contexts[0] || !ok || deadline.After(finished.Add(5*time.Second)) || deadline.Before(start) {
			t.Fatal("query changed or renewed the shared five-second context")
		}
	}
	earlier := time.Now().Add(time.Second)
	early, stopEarly := context.WithDeadline(context.Background(), earlier)
	s = clean("aervium_runtime")
	if _, err := Collect(early, "aervium_runtime", s); err != nil {
		t.Fatal("earlier live caller deadline failed")
	}
	stopEarly()
	for _, queryContext := range s.contexts {
		deadline, _ := queryContext.Deadline()
		if !deadline.Equal(earlier) {
			t.Fatal("collector widened the caller deadline")
		}
	}
	for query := 0; query < 4; query++ {
		ctx, cancel := context.WithCancel(context.Background())
		s = clean("aervium_runtime")
		s.queryHook = func(index int) {
			if index == query {
				cancel()
			}
		}
		reject(t, s, ctx, "aervium_runtime", ErrQuery)
		cancel()
		if len(s.queries) != query+1 {
			t.Fatal("cancellation allowed another query")
		}
	}
	for _, stage := range []string{"rows", "session"} {
		ctx, cancel := context.WithCancel(context.Background())
		s = clean("aervium_runtime")
		entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		hook := func() { close(entered); <-release }
		if stage == "rows" {
			s.rows[0].closeHook = hook
		} else {
			s.closeHook = hook
		}
		go func() {
			result, err := Collect(ctx, "aervium_runtime", s)
			if result.Bytes != nil || result.SHA256 != [32]byte{} {
				done <- errors.New("artifact escaped during canceled cleanup")
			} else {
				done <- err
			}
		}()
		<-entered
		cancel()
		select {
		case <-done:
			t.Fatal("cancellation returned before owned cleanup confirmed exit")
		default:
		}
		if stage == "rows" && s.closes != 0 {
			t.Fatal("session released while a result worker was held")
		}
		close(release)
		if err := <-done; err != ErrQuery || s.closes != 1 {
			t.Fatal("confirmed late cleanup produced success or lost ownership")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s = clean("aervium_runtime")
	reject(t, s, ctx, "aervium_runtime", ErrQuery)
	if len(s.queries) != 0 {
		t.Fatal("expired attempt reached a query")
	}
}

func TestCleanupUncertaintyAndInvalidInputs(t *testing.T) {
	for query := 0; query < 4; query++ {
		s := clean("aervium_runtime")
		s.rows[query].closeErr = errPrivate
		reject(t, s, context.Background(), "aervium_runtime", ErrCleanup)
	}
	for _, faulty := range []bool{false, true} {
		s := clean("aervium_runtime")
		s.closeErr = errPrivate
		if faulty {
			s.rows[0].values[0][0] = canary
		}
		reject(t, s, context.Background(), "aervium_runtime", ErrCleanup)
	}
	for _, peer := range []string{"", "postgres", canary, "AERVIUM_RUNTIME"} {
		s := clean(peer)
		reject(t, s, context.Background(), peer, ErrObservation)
		if len(s.queries) != 0 {
			t.Fatal("invalid peer reached a query")
		}
	}
	s := clean("aervium_runtime")
	reject(t, s, nil, "aervium_runtime", ErrObservation)
	if result, err := Collect(context.Background(), "aervium_runtime", nil); err != ErrObservation || result.Bytes != nil {
		t.Fatal("nil session accepted")
	}
}

func TestExactEncodingProfileAndQueryAuthority(t *testing.T) {
	expected, obj := golden(t)
	// Translate independent JSON numbers to the byte codec's explicit int64 type.
	obj["role_slice_contract"] = int64(1)
	for _, role := range obj["roles"].([]any) {
		role.(map[string]any)["connection_limit"] = int64(-1)
	}
	limits := catalogbytes.Limits{Bytes: 1005, Depth: 4, Nodes: 103, Container: 11, String: 28}
	encoded, err := catalogbytes.Encode(obj, limits)
	if err != nil || !bytes.Equal(encoded, expected) {
		t.Fatal("exact independent semantic encoding ceilings disagree")
	}
	for cap := 0; cap < 5; cap++ {
		under := limits
		switch cap {
		case 0:
			under.Bytes--
		case 1:
			under.Depth--
		case 2:
			under.Nodes--
		case 3:
			under.Container--
		case 4:
			under.String--
		}
		if value, err := catalogbytes.Encode(obj, under); err != catalogbytes.ErrLimit || value != nil {
			t.Fatal("one-under semantic artifact budget accepted")
		}
	}
	contract, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/catalog-role-slice-v1.md")
	if err != nil {
		t.Fatal("admitted contract unavailable")
	}
	parts := strings.Split(string(contract), "```sql\n")
	if len(parts) != 5 {
		t.Fatal("admitted query inventory changed")
	}
	for index, sql := range []string{contextQuery, rolesQuery, membershipsQuery, settingsQuery} {
		normative := strings.TrimSpace(strings.SplitN(parts[index+1], "```", 2)[0]) + "\n"
		if sql != normative {
			t.Fatal("compiled query source differs from admitted contract")
		}
	}
}

func TestConcurrentCollectors(t *testing.T) {
	expected, _ := golden(t)
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			result, err := Collect(context.Background(), "aervium_runtime", clean("aervium_runtime"))
			if err != nil || !bytes.Equal(result.Bytes, expected) {
				t.Error("independent concurrent collector failed")
			}
		}()
	}
	group.Wait()
}
