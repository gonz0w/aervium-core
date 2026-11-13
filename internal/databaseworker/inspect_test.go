// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"testing"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func TestTransactionPureInspectFreshBindingAndOwnPreflight(t *testing.T) {
	request := transactionFixture(InspectFresh)
	var packet bytes.Buffer
	if WriteTransactionRequest(&packet, request) != nil || packet.Len() != 35 {
		t.Fatal("fixed28byteinspection")
	}
	got, e := ReadTransactionRequest(bytes.NewReader(packet.Bytes()[1:]))
	if e != nil || got != request {
		t.Fatal("inspectionbinding")
	}
	request.Key.ID[0] = 1
	packet.Reset()
	if WriteTransactionRequest(&packet, request) != ErrAdmission || packet.Len() != 0 {
		t.Fatal("inspectionextrapayload")
	}
	for _, admin := range []bool{false, true} {
		family := &databaseTransactions{guard: &pgxDatabase{plan: databasePlan{administrator: admin}}}
		action := InspectFresh
		if admin {
			action = RegisterFresh
		}
		packet.Reset()
		if family.run(context.Background(), transactionFixture(action), &packet) != nil || family.bookkeeping != nil || family.outer != nil {
			t.Fatal("unownedinspectionorregistrationacquired")
		}
		result, e := ReadTransactionResult(&packet, action)
		if e != nil || result.Code != TransactionRejected || result.Commit != statecontrol.NoCommitAttempt || !family.failed {
			t.Fatal("preflightrefusal")
		}
	}
}

func TestTransactionPureInspectFreshCannotReplayAcknowledgedInspection(t *testing.T) {
	binding := transactionFixture(InspectFresh).Binding
	f := &databaseTransactions{guard: &pgxDatabase{plan: databasePlan{administrator: true}}, inspected: true, bound: true, binding: binding}
	var out bytes.Buffer
	if f.run(context.Background(), transactionFixture(InspectFresh), &out) != nil || !f.failed || f.bookkeeping != nil {
		t.Fatal("inspectionreplayed")
	}
	r, e := ReadTransactionResult(&out, InspectFresh)
	if e != nil || r.Code != TransactionRejected {
		t.Fatal("replayacknowledged")
	}
}
