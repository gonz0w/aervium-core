// SPDX-License-Identifier: BSD-3-Clause
package servicephase

import (
	"context"
	"testing"
	"time"
)

func phaseFixture(t *testing.T) *Context {
	t.Helper()
	s, e := New(context.Background(), time.Now().Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Fail)
	return s
}
func TestServicePhasePureOriginalContextAcrossEpochs(t *testing.T) {
	s := phaseFixture(t)
	wrapped, cancel := context.WithCancel(s)
	defer cancel()
	if From(wrapped) != s {
		t.Fatal("original phase owner lost through standard context")
	}
	startup := s.StartupDeadline()
	if s.Promote() != nil {
		t.Fatal("promote")
	}
	for id := uint64(1); id <= 70; id++ {
		d := time.Now().Add(time.Second)
		if s.BeginEpoch(id, d) != nil {
			t.Fatal("new bounded logical operation")
		}
		p, n, b, live := s.Snapshot()
		if p != Epoch || n != id || !b.Equal(d) || !live || s.StartupDeadline() != startup {
			t.Fatal("original/epoch bindings changed")
		}
		if s.EndEpoch(id) != nil {
			t.Fatal("positive original operation end")
		}
		if _, ok := s.Deadline(); ok {
			t.Fatal("idle exposes SQL authority")
		}
	}
	if s.Shutdown(time.Now().Add(time.Second)) != nil || s.Finish() != nil || s.Err() == nil {
		t.Fatal("single original shutdown")
	}
	if s.BeginEpoch(71, time.Now().Add(time.Second)) == nil {
		t.Fatal("completed service revived")
	}
}
func TestServicePhasePureInvalidTransitionsAreTerminal(t *testing.T) {
	for _, mode := range []string{"replay", "wide", "active-shutdown", "wrong-end", "duplicate-promote", "expired"} {
		t.Run(mode, func(t *testing.T) {
			s := phaseFixture(t)
			if s.Promote() != nil {
				t.Fatal("promote")
			}
			var e error
			switch mode {
			case "replay":
				e = s.BeginEpoch(2, time.Now().Add(time.Second))
			case "wide":
				e = s.BeginEpoch(1, time.Now().Add(6*time.Second))
			case "duplicate-promote":
				e = s.Promote()
			case "expired":
				e = s.BeginEpoch(1, time.Now().Add(-time.Nanosecond))
			default:
				if s.BeginEpoch(1, time.Now().Add(time.Second)) != nil {
					t.Fatal("begin")
				}
				if mode == "active-shutdown" {
					e = s.Shutdown(time.Now().Add(time.Second))
				} else {
					e = s.EndEpoch(2)
				}
			}
			if e == nil || s.Err() == nil {
				t.Fatal("invalid transition did not invalidate same owner")
			}
			if s.BeginEpoch(1, time.Now().Add(time.Second)) == nil {
				t.Fatal("failed epoch replenished")
			}
		})
	}
}
func TestServicePhasePureExpiryCannotBeExtended(t *testing.T) {
	s := phaseFixture(t)
	if s.Promote() != nil || s.BeginEpoch(1, time.Now().Add(time.Second)) != nil {
		t.Fatal("begin")
	}
	s.mu.Lock()
	s.bound = time.Now().Add(-time.Nanosecond)
	s.mu.Unlock()
	if s.EndEpoch(1) == nil || s.Shutdown(time.Now().Add(time.Second)) == nil {
		t.Fatal("expired attempt borrowed cleanup/next epoch")
	}
}
func TestServicePhasePureOriginalCancellationStopsAdmission(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	s, e := New(parent, time.Now().Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Fail()
	if s.Promote() != nil {
		t.Fatal("promote")
	}
	cancel()
	if _, _, _, ok := s.Snapshot(); ok || s.Shutdown(time.Now().Add(time.Second)) == nil {
		t.Fatal("cancelled original obtained a new shutdown lease")
	}
}
