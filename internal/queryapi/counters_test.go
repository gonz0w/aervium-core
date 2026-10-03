// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/identity"
)

// M1-AUDIT-001: completed outcomes include failures and never count audit phases.
func TestCountersObserveWireOutcomes(t *testing.T) {
	item := load(t).Vectors[0]
	h, _ := setup(t, item, io.Discard)
	for i := 0; i < 4; i++ {
		r := request(t, item)
		switch i {
		case 1:
			r.Header.Del("Authorization")
		case 2:
			r.Method = http.MethodPut
		case 3:
			r = r.WithContext(canceledContext())
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	c := h.Snapshot()
	if c.Requests != 4 || c.Succeeded != 1 || c.Rejected != 3 || c.Actions["GetCallerIdentity"] != 1 || c.Actions["unknown"] != 3 || c.Rejections["authentication"] != 1 || c.Rejections["validation"] != 1 || c.Rejections["cancellation"] != 1 || c.Latency.Count != 4 {
		t.Fatalf("wrong completed outcome counts: %+v", c)
	}
	var buckets uint64
	for _, bucket := range c.Latency.Buckets {
		buckets += bucket.Count
	}
	if buckets != c.Requests || c.Latency.Total < c.Latency.Max {
		t.Fatal("latency lost samples")
	}
	// Returned containers must not let the caller rewrite subsequent diagnostics.
	c.Actions["injected-secret-label"] = 1
	c.Rejections["authentication"] = 999
	c.Latency.Buckets[0].Count = 999
	got := h.Snapshot()
	if len(got.Actions) != 4 || got.Rejections["authentication"] != 1 || got.Latency.Buckets[0].Count == 999 {
		t.Fatal("snapshot aliased state")
	}
}
func canceledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestCountersCaptureAuditFailurePanicAndCapacity(t *testing.T) {
	item := load(t).Vectors[0]
	for _, writer := range []io.Writer{brokenAudit{}, brokenAudit{short: true}, brokenAudit{panic: true}} {
		h, _ := setup(t, item, writer)
		h.ServeHTTP(httptest.NewRecorder(), request(t, item))
		c := h.Snapshot()
		if c.Requests != 1 || c.Succeeded != 0 || c.Rejections["internal"] != 1 {
			t.Fatal("audit failure counted as success")
		}
	}
	h, _ := setup(t, item, io.Discard)
	for i := 0; i < cap(h.slots); i++ {
		h.slots <- struct{}{}
	}
	h.ServeHTTP(httptest.NewRecorder(), request(t, item))
	if h.Snapshot().Rejections["capacity"] != 1 {
		t.Fatal("saturation not observed")
	}
	<-h.slots
	h.config.Verifier.Lookup = nil // panics during verification; generic recovery remains observed
	h.ServeHTTP(httptest.NewRecorder(), request(t, item))
	if h.Snapshot().Rejections["internal"] != 1 {
		t.Fatal("recovered panic not observed")
	}
}

func TestCountersBoundLabelsConcurrentSamplesAndOverflow(t *testing.T) {
	c := newCounters("iam")
	for action := range c.value.Actions {
		if action != "unknown" && action != "unsupported" && (!identity.Supported(action) || action == "AssumeRole") {
			t.Fatal("unimplemented action label")
		}
	}
	if len(c.value.Actions) != 23 {
		t.Fatal("IAM action coverage incomplete")
	}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.observe("untrusted-label-canary", "untrusted-code-canary", time.Millisecond)
		}()
	}
	wg.Wait()
	c.observe("CreateAccessKey", "LimitExceeded", 2*time.Second)
	c.observe("GetUser", "AccessDenied", -time.Second)
	if c.value.Requests != 102 || len(c.value.Actions) != 23 || len(c.value.Rejections) != 9 || c.value.QuotaDenials != 1 || c.value.Rejections["authorization"] != 1 || c.value.Latency.Buckets[6].Count != 1 {
		t.Fatal("unbounded labels or lost samples")
	}
	data, _ := json.Marshal(c.value)
	if bytes.Contains(data, []byte("canary")) {
		t.Fatal("raw input became a diagnostic label")
	}
	if addCounter(math.MaxUint64, 1) != math.MaxUint64 || addCounter(math.MaxUint64-1, 2) != math.MaxUint64 {
		t.Fatal("long-running counters wrap")
	}
}

// M1-AUDIT-001 regression: caller-selected session names never enter audit IDs.
func TestRoleSessionAuditUsesImmutableRoleID(t *testing.T) {
	item := load(t).Vectors[0]
	var audit bytes.Buffer
	h, p := setup(t, item, &audit)
	p.RoleID = "synthetic-role-id"
	p.UserID = p.RoleID + ":synthetic-private-session-canary"
	if !h.recordPhase("correlation", "GetCallerIdentity", p, "", "result", auditPrincipalID(p), time.Now()) {
		t.Fatal("audit refused")
	}
	var event auditEvent
	if json.Unmarshal(audit.Bytes(), &event) != nil || event.PrincipalID != p.RoleID || event.ResourceID != p.RoleID || strings.Contains(audit.String(), "canary") {
		t.Fatal("session name leaked into audit")
	}
}

// M1-LIMIT-001: health must not create an unbounded bypass around Query slots.
func TestHealthSharesHandlerLimitWithoutCountingPolls(t *testing.T) {
	item := load(t).Vectors[0]
	h, _ := setup(t, item, io.Discard)
	for i := 0; i < cap(h.slots); i++ {
		h.slots <- struct{}{}
	}
	called := false
	health := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called = true; w.WriteHeader(200) })
	w := httptest.NewRecorder()
	h.ServeHealth(w, request(t, item), health)
	if called || w.Code != 503 || h.Snapshot().Requests != 0 {
		t.Fatal("health bypassed saturation or entered Query counters")
	}
	<-h.slots
	h.ServeHealth(httptest.NewRecorder(), request(t, item), health)
	if !called || len(h.slots) != 63 || h.Snapshot().Requests != 0 {
		t.Fatal("health leaked slot or counted poll")
	}
}
