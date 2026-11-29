// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Fixed in-memory scheduling only; no source/syscall, child or SQL is run.
type pureFreshChild struct {
	pureTransactionChild
	response   databaseworker.FreshResult
	loaded     statecontrol.HydratedState
	freshCalls int
	freshHook  func()
}

func (c *pureFreshChild) fresh(context.Context, databaseworker.FreshRequest) (databaseworker.FreshResult, statecontrol.HydratedState, error) {
	c.freshCalls++
	if c.freshHook != nil {
		c.freshHook()
	}
	return c.response, c.loaded, nil
}

func pureFreshProcess(t *testing.T) (*databaseProcess, *pureTransactionSources, *pureFreshChild, statecontrol.Binding) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	s := &pureTransactionSources{}
	c := &pureFreshChild{}
	b := statecontrol.Binding{Environment: [16]byte{1}, Account: [12]byte{'0', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0'}}
	p := &databaseProcess{ctx: ctx, ready: true, sources: s, child: c, installerOwner: &installerStorageState{}}
	return p, s, c, b
}

func TestDatabaseFreshPureRequiresOwnRegistration(t *testing.T) {
	p, s, c, b := pureFreshProcess(t)
	q := databaseworker.FreshRequest{Action: databaseworker.BeginFresh, Binding: b, Key: statecontrol.KeyLifetime{ID: [16]byte{2}, Slot: 1}}
	if _, _, e := p.exchangeFresh(p.ctx, q); e == nil || s.checks != 0 || c.freshCalls != 0 {
		t.Fatal("orphan registration resumed")
	}
	c.result = databaseworker.TransactionResult{Action: databaseworker.RegisterFresh, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}
	if _, _, e := p.exchangeTransaction(p.ctx, databaseworker.TransactionRequest{Action: databaseworker.RegisterFresh, Binding: b, Key: q.Key}); e == nil || c.calls != 0 {
		t.Fatal("registration reached child without own preflight")
	}
	c.result = databaseworker.TransactionResult{Action: databaseworker.InspectFresh, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}
	if _, _, e := p.exchangeTransaction(p.ctx, databaseworker.TransactionRequest{Action: databaseworker.InspectFresh, Binding: b}); e != nil || p.inspected == nil {
		t.Fatal("own inspection not retained")
	}
	beforeInspectionReplay := c.calls
	if _, _, e := p.exchangeTransaction(p.ctx, databaseworker.TransactionRequest{Action: databaseworker.InspectFresh, Binding: b}); e == nil || c.calls != beforeInspectionReplay {
		t.Fatal("own inspection replay reached child")
	}
	c.result = databaseworker.TransactionResult{Action: databaseworker.RegisterFresh, Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}
	if _, _, e := p.exchangeTransaction(p.ctx, databaseworker.TransactionRequest{Action: databaseworker.RegisterFresh, Binding: b, Key: q.Key}); e != nil || p.freshFlow == nil || p.freshFlow.binding != b || p.freshFlow.key != q.Key {
		t.Fatal("own acknowledged registration not bound")
	}
	c.response = databaseworker.FreshResult{Action: databaseworker.BeginFresh, Code: databaseworker.FreshStaged, Commit: statecontrol.NoCommitAttempt}
	if _, _, e := p.exchangeFresh(p.ctx, q); e != nil || p.freshFlow.phase != databaseworker.BeginFresh {
		t.Fatal("original staged begin refused")
	}
	before := c.freshCalls
	if _, _, e := p.exchangeFresh(p.ctx, q); e == nil || c.freshCalls != before {
		t.Fatal("begin replay reached original child")
	}
}

func TestDatabaseFreshPureStagingAndCommitAreDistinct(t *testing.T) {
	p, _, c, b := pureFreshProcess(t)
	p.freshFlow = &databaseFreshFlow{binding: b, key: statecontrol.KeyLifetime{ID: [16]byte{2}, Slot: 1}, phase: databaseworker.BeginFresh}
	q := databaseworker.FreshRequest{Action: databaseworker.PrepareFresh, Binding: b, State: &statecontrol.FreshState{Binding: b}}
	c.response = databaseworker.FreshResult{Action: q.Action, Code: databaseworker.FreshStaged, Commit: statecontrol.NoCommitAttempt}
	if _, _, e := p.exchangeFresh(p.ctx, q); e != nil || p.freshFlow.phase != databaseworker.PrepareFresh || p.freshFlow.done {
		t.Fatal("uncommitted preparation implied completion")
	}
	before := c.calls
	if _, _, e := p.exchangeTransaction(p.ctx, databaseworker.TransactionRequest{Action: databaseworker.ReserveAttempt}); e == nil || c.calls != before {
		t.Fatal("post-prepare reservation permitted")
	}
	q = databaseworker.FreshRequest{Action: databaseworker.CommitFresh, Binding: b}
	c.response = databaseworker.FreshResult{Action: q.Action, Code: databaseworker.FreshCommitted, Commit: statecontrol.Committed}
	c.loaded.Control.Binding = b
	if _, _, e := p.exchangeFresh(p.ctx, q); e != nil || !p.freshFlow.done {
		t.Fatal("exact committed state suppressed")
	}
	before = c.freshCalls
	if _, _, e := p.exchangeFresh(p.ctx, q); e == nil || c.freshCalls != before {
		t.Fatal("committed original replayed")
	}
}

func TestDatabaseFreshPureLateUnknownAndForeignRetain(t *testing.T) {
	for _, mode := range []string{"unknown", "late-final-guard", "foreign-commit"} {
		t.Run(mode, func(t *testing.T) {
			p, s, c, b := pureFreshProcess(t)
			p.freshFlow = &databaseFreshFlow{binding: b, phase: databaseworker.PrepareFresh}
			q := databaseworker.FreshRequest{Action: databaseworker.CommitFresh, Binding: b}
			c.response = databaseworker.FreshResult{Action: q.Action, Code: databaseworker.FreshCommitted, Commit: statecontrol.Committed}
			c.loaded.Control.Binding = b
			switch mode {
			case "unknown":
				c.response.Code = databaseworker.FreshUnknown
				c.response.Commit = statecontrol.CommitUnknown
			case "foreign-commit":
				c.loaded.Control.Binding.Environment = [16]byte{9}
			case "late-final-guard":
				work, cancel := context.WithCancel(p.ctx)
				defer cancel()
				p.ctx = work
				s.hook = func(n int) {
					if n == 2 {
						cancel()
					}
				}
			}
			original := p.ctx
			if _, _, e := p.exchangeFresh(original, q); e != errIdentityLifetimeShutdown || p.ready || p.closeErr != errIdentityLifetimeShutdown || s.closes != 0 || p.sources != s {
				t.Fatal("unknown/late/foreign phase lost original ownership")
			}
		})
	}
}

func TestDatabaseFreshPureNullActivationAndDeadlines(t *testing.T) {
	p, s, c, b := pureFreshProcess(t)
	if _, _, e := p.fresh(p.ctx, databaseworker.FreshRequest{Action: databaseworker.BeginFresh, Binding: b}); e == nil || s.checks != 0 || c.freshCalls != 0 {
		t.Fatal("null gate touched sources")
	}
	now := time.Now()
	original, _ := p.ctx.Deadline()
	for _, action := range []databaseworker.FreshAction{databaseworker.BeginFresh, databaseworker.PrepareFresh} {
		if d, e := databaseFreshDeadline(p.ctx, action, now); e != nil || !d.Equal(original) {
			t.Fatal("fresh startup ceiling changed")
		}
	}
	for _, action := range []databaseworker.FreshAction{databaseworker.CommitFresh, databaseworker.AbortFresh} {
		if d, e := databaseFreshDeadline(p.ctx, action, now); e != nil || !d.Equal(now.Add(5*time.Second)) {
			t.Fatal("commit/abort dependency ceiling changed")
		}
	}
}

func TestDatabaseFreshPureDefiniteRollbackPreserved(t *testing.T) {
	p, s, c, b := pureFreshProcess(t)
	p.freshFlow = &databaseFreshFlow{binding: b, phase: databaseworker.BeginFresh}
	q := databaseworker.FreshRequest{Action: databaseworker.PrepareFresh, Binding: b, State: &statecontrol.FreshState{Binding: b}}
	c.response = databaseworker.FreshResult{Action: q.Action, Code: databaseworker.FreshRejected, Commit: statecontrol.RolledBack}
	r, _, e := p.exchangeFresh(p.ctx, q)
	if e != errIdentityOwner || r != c.response || !p.freshFlow.done || p.freshFlow.phase != 0 || s.closes != 0 || p.closeErr != nil {
		t.Fatal("positive abort became unknown or released original cleanup")
	}
	before := c.freshCalls
	if _, _, e = p.exchangeFresh(p.ctx, q); e == nil || c.freshCalls != before {
		t.Fatal("definitely failed original replayed")
	}
}
