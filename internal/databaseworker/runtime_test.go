// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"testing"
)

func TestRuntimeReadPureWireAndSequencing(t *testing.T) {
	binding := transactionFixture(LoadState).Binding
	for _, action := range []ReadAction{BeginRead, LoadRead, CompleteRead, AbortRead, BeginEndpoint, LoadEndpoint, CompleteEndpoint} {
		v := ReadRequest{Action: action, Binding: binding}
		if action == CompleteRead {
			v.Record = &durableaudit.Record{Binding: durableaudit.Binding{Environment: binding.Environment, Account: string(binding.Account[:])}, EventID: [16]byte{1}, RequestID: [16]byte{2}, Service: "sts", Action: "GetCallerIdentity", Result: "success", Phase: "result"}
		}
		var b bytes.Buffer
		if WriteReadRequest(&b, v) != nil {
			t.Fatal("write")
		}
		wire := append([]byte(nil), b.Bytes()...)
		got, e := ReadReadRequest(bytes.NewReader(wire[1:]))
		if e != nil || got.Action != action || got.Binding != binding {
			t.Fatal("roundtrip")
		}
		wire = append(wire, 'x')
		if _, e = ReadReadRequest(bytes.NewReader(wire[1:])); e != nil {
			t.Fatal("nextcommandnotconsumed")
		}
		v.Time = statecontrol.UTC{Seconds: -1}
		b.Reset()
		if WriteReadRequest(&b, v) != ErrAdmission || b.Len() != 0 {
			t.Fatal("badpayload")
		}
	}
	f := &databaseTransactions{guard: &pgxDatabase{plan: databasePlan{service: true}}, binding: binding, bound: true}
	var b bytes.Buffer
	if f.runRead(context.Background(), ReadRequest{Action: LoadRead, Binding: binding}, &b) != nil || !f.failed {
		t.Fatal("missingoriginalouter")
	}
	r, e := ReadReadResult(&b, LoadRead)
	if e != nil || r.Code != ReadRejected || r.Commit != statecontrol.NoCommitAttempt {
		t.Fatal("stagingproof")
	}
}
func TestRuntimeReadPureResultKnowledge(t *testing.T) {
	for _, v := range []ReadResult{{BeginRead, ReadStaged, statecontrol.NoCommitAttempt}, {LoadRead, ReadStaged, statecontrol.NoCommitAttempt}, {CompleteRead, ReadCommitted, statecontrol.Committed}, {CompleteRead, ReadUnknown, statecontrol.CommitUnknown}, {CompleteRead, ReadUnusable, statecontrol.Committed}, {AbortRead, ReadAborted, statecontrol.RolledBack}, {BeginEndpoint, ReadStaged, statecontrol.NoCommitAttempt}, {LoadEndpoint, ReadStaged, statecontrol.NoCommitAttempt}, {CompleteEndpoint, ReadCommitted, statecontrol.Committed}} {
		var b bytes.Buffer
		if WriteReadResult(&b, v) != nil {
			t.Fatal("write")
		}
		got, e := ReadReadResult(&b, v.Action)
		if e != nil || got != v {
			t.Fatal("knowledge")
		}
	}
	for _, v := range []ReadResult{{CompleteRead, ReadCommitted, statecontrol.NoCommitAttempt}, {BeginRead, ReadCommitted, statecontrol.Committed}, {LoadRead, ReadStaged, statecontrol.Committed}} {
		var b bytes.Buffer
		if WriteReadResult(&b, v) != ErrAdmission || b.Len() != 0 {
			t.Fatal("falsecommit")
		}
	}
}
