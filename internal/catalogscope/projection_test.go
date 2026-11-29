// SPDX-License-Identifier: BSD-3-Clause
package catalogscope

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Public invented metadata and synchronous intercepted rows only. No connection,
// worker, credentials, native source, filesystem, listener or private crypto.
type projectionSession struct {
	scope         *fakeSession
	functions     *functionSession
	relations     *relationFakeSession
	calls, closes int
	contexts      []context.Context
	queryHook     func(int)
	closeHook     func()
	closeErr      error
}

func projectionFixture() *projectionSession {
	return &projectionSession{scope: clean("aervium_runtime"), functions: functionPureFixture(), relations: relationFixture()}
}
func (s *projectionSession) Query(ctx context.Context, sql string) (Rows, error) {
	if s.closes != 0 {
		return nil, errScopePrivate
	}
	at := s.calls
	want, ok := ProjectionQueryText(at)
	if !ok || want != sql {
		return nil, errScopePrivate
	}
	s.calls++
	s.contexts = append(s.contexts, ctx)
	if s.queryHook != nil {
		s.queryHook(at)
	}
	switch {
	case at < 7:
		return s.scope.Query(ctx, sql)
	case at < 10:
		if s.scope.rows[6].closes != 1 {
			return nil, errScopePrivate
		}
		return s.functions.Query(ctx, sql)
	case at < 12:
		if s.functions.rows[2].closes != 1 {
			return nil, errScopePrivate
		}
		return s.relations.Query(ctx, sql)
	default:
		return nil, errScopePrivate
	}
}
func (s *projectionSession) Close() error {
	s.closes++
	if s.closeHook != nil {
		s.closeHook()
	}
	return s.closeErr
}
func projectionCollect(t *testing.T, s *projectionSession) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, e := CollectProjection(ctx, "aervium_runtime", s)
	if e != nil {
		t.Fatal(e)
	}
	if s.calls != 12 || s.closes != 1 || s.scope.closes != 0 || s.functions.closes != 0 || s.relations.closes != 0 {
		t.Fatal("original cleanup or complete fixed query sequence")
	}
	for _, ctx2 := range s.contexts {
		d, _ := ctx2.Deadline()
		original, _ := ctx.Deadline()
		if ctx2 != s.contexts[0] || !d.Equal(original) {
			t.Fatal("original context renewed or changed")
		}
	}
	return r
}
func projectionEncodeTest(t *testing.T, value any) []byte {
	t.Helper()
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(value) != nil {
		t.Fatal("test encode")
	}
	return b.Bytes()
}
func TestProjectionPureOneSessionAndIndependentEncoding(t *testing.T) {
	s := projectionFixture()
	r := projectionCollect(t, s)
	var obj map[string]any
	d := json.NewDecoder(bytes.NewReader(r.Bytes))
	d.UseNumber()
	if d.Decode(&obj) != nil {
		t.Fatal("json")
	}
	if len(obj) != 5 || obj["profile"] != projectionProfile || len(obj["functions"].([]any)) != 2 || len(obj["relations"].([]any)) != 18 {
		t.Fatal("selected-family shape")
	}
	count := 0
	for _, value := range obj["relations"].([]any) {
		count += len(value.(map[string]any)["columns"].([]any))
	}
	if count != 156 {
		t.Fatal("source columns including boolean")
	}
	if !bytes.Equal(projectionEncodeTest(t, obj), r.Bytes) || CompareProjection(r.Bytes, r.Bytes) != nil {
		t.Fatal("independent encoder or comparator")
	}
	s2 := projectionFixture()
	for _, rows := range []*fakeRows{s2.functions.rows[0], s2.functions.rows[1], s2.functions.rows[2], s2.relations.rows[0], s2.relations.rows[1]} {
		for lo, hi := 0, len(rows.data)-1; lo < hi; lo, hi = lo+1, hi-1 {
			rows.data[lo], rows.data[hi] = rows.data[hi], rows.data[lo]
		}
	}
	r2 := projectionCollect(t, s2)
	if CompareProjection(r.Bytes, r2.Bytes) != nil {
		t.Fatal("set order changed semantic output")
	}
}
func TestProjectionPureRefusalAndCleanupAcrossStages(t *testing.T) {
	for stage := 0; stage < 12; stage++ {
		t.Run(time.Duration(stage).String(), func(t *testing.T) {
			s := projectionFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.queryHook = func(i int) {
				if i == stage {
					cancel()
				}
			}
			r, e := CollectProjection(ctx, "aervium_runtime", s)
			if e == nil || len(r.Bytes) != 0 || s.closes != 1 || s.calls > stage+1 {
				t.Fatal("cancellation revived query/result or lost original cleanup")
			}
		})
	}
	for _, atClose := range []bool{false, true} {
		s := projectionFixture()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if atClose {
			s.closeHook = cancel
		} else {
			s.closeErr = errScopePrivate
		}
		r, e := CollectProjection(ctx, "aervium_runtime", s)
		if len(r.Bytes) != 0 || s.closes != 1 || atClose && e != ErrQuery || !atClose && e != ErrCleanup {
			t.Fatal("late cleanup supplied positive result")
		}
	}
	s := projectionFixture()
	s.functions.rows[1].closeErr = errScopePrivate
	r, e := CollectProjection(context.Background(), "aervium_runtime", s)
	if !errors.Is(e, ErrCleanup) || len(r.Bytes) != 0 || s.relations.queries != 0 || s.closes != 1 {
		t.Fatal("unjoined function result allowed later work")
	}
	s = projectionFixture()
	s.relations.rows[1].scanErr = errScopePrivate
	r, e = CollectProjection(context.Background(), "aervium_runtime", s)
	if e == nil || len(r.Bytes) != 0 || s.closes != 1 || s.relations.rows[1].closes != 1 {
		t.Fatal("late column fault escaped whole result")
	}
}
func TestProjectionPureBothInputsValidateEveryField(t *testing.T) {
	r := projectionCollect(t, projectionFixture())
	faults := map[string]func(map[string]any){
		"unknown-root":     func(o map[string]any) { o["permission"] = true },
		"unknown-function": func(o map[string]any) { o["functions"].([]any)[0].(map[string]any)["permission"] = true },
		"ordered-function-argument": func(o map[string]any) {
			a := o["functions"].([]any)[0].(map[string]any)["arguments"].([]any)
			a[0], a[1] = a[1], a[0]
		},
		"column-order": func(o map[string]any) {
			a := o["relations"].([]any)[0].(map[string]any)["columns"].([]any)
			a[0], a[1] = a[1], a[0]
		},
		"column-metadata": func(o map[string]any) {
			o["relations"].([]any)[0].(map[string]any)["columns"].([]any)[0].(map[string]any)["has_default"] = true
		},
		"source-body":                    func(o map[string]any) { o["functions"].([]any)[0].(map[string]any)["body_hex"] = "" },
		"unknown-scope":                  func(o map[string]any) { o["scope"].(map[string]any)["permission"] = true },
		"same-count-relation-substitute": func(o map[string]any) { a := o["relations"].([]any); a[0] = a[1] },
	}
	for n, f := range faults {
		t.Run(n, func(t *testing.T) {
			var o map[string]any
			d := json.NewDecoder(bytes.NewReader(r.Bytes))
			d.UseNumber()
			if d.Decode(&o) != nil {
				t.Fatal("json")
			}
			f(o)
			bad := projectionEncodeTest(t, o)
			if CompareProjection(bad, bad) == nil || CompareProjection(r.Bytes, bad) == nil || CompareProjection(bad, r.Bytes) == nil {
				t.Fatal("equal malformed or one malformed artifact passed")
			}
		})
	}
	var o map[string]any
	d := json.NewDecoder(bytes.NewReader(r.Bytes))
	d.UseNumber()
	if d.Decode(&o) != nil {
		t.Fatal("json")
	}
	o["scope"].(map[string]any)["database"].([]any)[0].(map[string]any)["encoding"] = "LATIN1"
	changed := projectionEncodeTest(t, o)
	if validateProjection(changed) != nil || CompareProjection(r.Bytes, changed) == nil {
		t.Fatal("captured native-profile metadata was ignored or falsely pinned")
	}
}
func TestProjectionPureBeforeCallbackRefusal(t *testing.T) {
	for _, i := range []int{-1, 12, 2147483647} {
		if q, ok := ProjectionQueryText(i); ok || q != "" {
			t.Fatal("unrecognized fixed query profile")
		}
	}
	for _, peer := range []string{"", "postgres"} {
		s := projectionFixture()
		r, e := CollectProjection(context.Background(), peer, s)
		if e == nil || len(r.Bytes) != 0 || s.calls != 0 || s.closes != 1 {
			t.Fatal("invalid peer entered collection")
		}
	}
	s := projectionFixture()
	//lint:ignore SA1012 Deliberately exercise the public nil-context refusal and owned cleanup contract.
	if r, e := CollectProjection(nil, "aervium_runtime", s); e == nil || len(r.Bytes) != 0 || s.calls != 0 || s.closes != 1 {
		t.Fatal("nil context")
	}
	if r, e := CollectProjection(context.Background(), "aervium_runtime", nil); e == nil || len(r.Bytes) != 0 {
		t.Fatal("nil session")
	}
}
