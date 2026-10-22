// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type pureTransactionSources struct {
	checks, closes int
	failAt         int
	hook           func(int)
}

func (*pureTransactionSources) open(context.Context) error {
	panic("no native source admission in pure transaction test")
}
func (s *pureTransactionSources) revalidate() error {
	s.checks++
	if s.hook != nil {
		s.hook(s.checks)
	}
	if s.failAt == s.checks {
		return errIdentityOwner
	}
	return nil
}
func (s *pureTransactionSources) close() error { s.closes++; return nil }

type pureTransactionChild struct {
	result databaseworker.TransactionResult
	state  statecontrol.HydratedState
	calls  int
	hook   func()
}

func (*pureTransactionChild) start(context.Context, []byte) (databaseworker.Response, error) {
	panic("no child creation in pure transaction test")
}
func (*pureTransactionChild) verify(context.Context) (databaseworker.Response, error) {
	return databaseworker.Checked, nil
}
func (*pureTransactionChild) close(context.Context) error { return nil }
func (c *pureTransactionChild) transaction(context.Context, databaseworker.TransactionRequest) (databaseworker.TransactionResult, statecontrol.HydratedState, error) {
	c.calls++
	if c.hook != nil {
		c.hook()
	}
	return c.result, c.state, nil
}

func TestDatabaseTransactionPureNullGatePrecedesOriginalSources(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := &pureTransactionSources{}
	c := &pureTransactionChild{}
	p := &databaseProcess{ctx: ctx, ready: true, sources: s, child: c}
	if databaseworker.DurableActivationAvailable() {
		t.Fatal("null native acceptance enabled")
	}
	if _, _, e := p.transaction(ctx, databaseworker.TransactionRequest{}); e != errIdentityOwner || s.checks != 0 || c.calls != 0 {
		t.Fatal("native acceptance refusal touched sources or child")
	}
}
func TestDatabaseTransactionPureOriginalHandoffAndUnknownRetention(t *testing.T) {
	for _, mode := range []string{"success", "unknown", "late", "late-final-guard", "changed-source", "foreign-response"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			s := &pureTransactionSources{}
			request := databaseworker.TransactionRequest{Action: databaseworker.AdvanceTime, Time: statecontrol.UTC{Seconds: 77}}
			c := &pureTransactionChild{result: databaseworker.TransactionResult{Action: request.Action, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed, Time: request.Time}}
			switch mode {
			case "unknown":
				c.result.Code = databaseworker.TransactionUnknown
				c.result.Commit = statecontrol.CommitUnknown
				c.result.Time = statecontrol.UTC{}
			case "late":
				c.hook = cancel
			case "late-final-guard":
				s.hook = func(n int) {
					if n == 2 {
						cancel()
					}
				}
			case "changed-source":
				s.failAt = 2
			case "foreign-response":
				c.result.Time.Seconds++
			}
			p := &databaseProcess{ctx: ctx, ready: true, sources: s, child: c}
			result, state, e := p.exchangeTransaction(ctx, request)
			if mode == "success" {
				if e != nil || result != c.result || len(state.Credentials) != 0 || s.checks != 2 || c.calls != 1 {
					t.Fatal("original exchange failed")
				}
				return
			}
			if e != errIdentityLifetimeShutdown || p.ready || p.closeErr != errIdentityLifetimeShutdown || p.sources != s || s.closes != 0 {
				t.Fatal("unknown handoff released or remained usable")
			}
			before := c.calls
			if _, _, e = p.exchangeTransaction(ctx, request); e == nil || c.calls != before {
				t.Fatal("terminal process reused")
			}
		})
	}
}
func TestDatabaseTransactionPureSharedGuardBudgetAndFixedActionDeadline(t *testing.T) {
	for _, n := range []int{-1, 63, 64, 100} {
		if next, ok := reserveDatabaseTransaction(n); ok || next != n {
			t.Fatal("transaction exceeded original guard count")
		}
	}
	if n, ok := reserveDatabaseTransaction(62); !ok || n != 64 {
		t.Fatal("last two guard checks refused")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	now := time.Now()
	for _, action := range []databaseworker.TransactionAction{databaseworker.AdvanceTime, databaseworker.ReserveAttempt, databaseworker.DiscoverState} {
		d, e := databaseTransactionDeadline(ctx, action, now)
		if e != nil || !d.Equal(now.Add(5*time.Second)) {
			t.Fatal("scalar attempt enlarged")
		}
	}
	d, e := databaseTransactionDeadline(ctx, databaseworker.LoadState, now)
	original, _ := ctx.Deadline()
	if e != nil || !d.Equal(original) {
		t.Fatal("startup load lost original finite ceiling")
	}
	cancel()
	if _, e = databaseTransactionDeadline(ctx, databaseworker.LoadState, now); e == nil {
		t.Fatal("canceled startup renewed")
	}
}
