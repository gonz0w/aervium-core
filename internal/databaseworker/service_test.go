// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/servicephase"
)

// Only fixed metadata, in-memory raw readers and counters. No actual driver,
// socket, credential capture, worker, child, DB or native operation occurs.
func TestServicePureCommandLiteralsAndRefusals(t *testing.T) {
	d := time.Now().Add(3 * time.Second)
	for _, v := range []ServiceCommand{{Action: PromoteService}, {Action: BeginServiceEpoch, Epoch: 1, Deadline: d}, {Action: EndServiceEpoch, Epoch: 1}, {Action: StopService, Deadline: d}} {
		var b bytes.Buffer
		if WriteServiceCommand(&b, v) != nil {
			t.Fatal("fixedcommand")
		}
		literal := b.Bytes()
		if literal[0] != byte(v.Action) {
			t.Fatal("commandbyte")
		}
		if v.Action == BeginServiceEpoch && (len(literal) != 17 || binary.BigEndian.Uint64(literal[1:9]) != 1 || binary.BigEndian.Uint64(literal[9:]) != uint64(d.UnixNano())) {
			t.Fatal("epochliteral")
		}
		got, e := ReadServiceCommand(bytes.NewReader(literal[1:]), v.Action)
		if e != nil || got.Action != v.Action || got.Epoch != v.Epoch || !got.Deadline.Equal(v.Deadline) {
			t.Fatal("commandroundtrip")
		}
		b.Reset()
		if WriteServiceResponse(&b, v.Action) != nil || ReadServiceResponse(&b, v.Action) != nil {
			t.Fatal("fixedack")
		}
	}
	for _, v := range []ServiceCommand{{Action: 'X'}, {Action: PromoteService, Epoch: 1}, {Action: EndServiceEpoch, Deadline: d}, {Action: BeginServiceEpoch, Deadline: d}, {Action: StopService, Epoch: 1, Deadline: d}, {Action: StopService, Deadline: time.Now().Add(-time.Second)}, {Action: StopService, Deadline: time.Now().Add(time.Hour)}} {
		var b bytes.Buffer
		if WriteServiceCommand(&b, v) != ErrAdmission || b.Len() != 0 {
			t.Fatal("invalidmetadataemitted")
		}
	}
	if _, e := ReadServiceCommand(bytes.NewReader([]byte{0}), BeginServiceEpoch); e != ErrAdmission {
		t.Fatal("truncatedepoch")
	}
	if ReadServiceResponse(bytes.NewReader([]byte{'A', 'E', 'S', 'P', 1, 'E', 1, 0}), BeginServiceEpoch) != ErrAdmission {
		t.Fatal("ackreservedbyte")
	}
}

func TestServicePureWriterMetadataAndNullGate(t *testing.T) {
	p, c, d, _ := protocolFixture(t)
	packet, e := encodeLifecycleRequest(c, p.initial, p.peer, nil, d, true)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := readRequest(bytes.NewReader(packet), d)
	if e != nil || !plan.service || plan.administrator {
		t.Fatal("writerroute")
	}
	root := p.initial
	root.RealUID = 0
	root.EffectiveUID = 0
	root.SavedUID = 0
	root.RealGID, root.EffectiveGID, root.SavedGID = 0, 0, 0
	root.Groups = []uint32{0}
	if _, e = InstallerRequest(c, root, InstallerBinding{1, 2}, d); e != nil {
		t.Fatal("valid finite root baseline")
	}
	if _, e = encodeLifecycleRequest(c, root, "root", &InstallerBinding{1, 2}, d, true); e != ErrAdmission {
		t.Fatal("rootserviceroute")
	}
	phase, e := servicephase.New(context.Background(), d)
	if e != nil {
		t.Fatal(e)
	}
	defer phase.Fail()
	engine := &pgxDatabase{plan: plan, lifetime: phase}
	if engine.service(phase, ServiceCommand{Action: PromoteService}) != ErrAdmission || !engine.failed {
		t.Fatal("nullgate")
	}
	if state, _, _, live := phase.Snapshot(); live || state != servicephase.Failed {
		t.Fatal("rejectedpromotionrevived")
	}
}

func TestServicePureEpochBudgetOriginalTransportAndTerminalRead(t *testing.T) {
	phase, e := servicephase.New(context.Background(), time.Now().Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer phase.Fail()
	raw := &backendFakeConn{}
	wire := &databaseFrames{done: true, auth: true, key: true}
	transport := &databaseTransport{raw: raw, phase: phase, guard: wire, rx: 17, tx: 19, ceiling: time.Now().Add(-time.Hour)}
	if phase.Promote() != nil || !transport.idle() || !raw.deadline.IsZero() {
		t.Fatal("originalidlehold")
	}
	// More than the old lifetime64 allowance, on exactly the same fake transport.
	for id := uint64(1); id <= 66; id++ {
		deadline := time.Now().Add(2 * time.Second)
		if phase.BeginEpoch(id, deadline) != nil || !transport.resetServiceBudget() || transport.rx != 0 || transport.tx != 0 {
			t.Fatal("epochbudget")
		}
		if !transport.idle() || !raw.deadline.Equal(deadline) {
			t.Fatal("epochfixeddeadline")
		}
		transport.rx, transport.tx = 17, 19
		wire.received, wire.frames = 17, 3
		if phase.EndEpoch(id) != nil || !transport.idle() || !raw.deadline.IsZero() {
			t.Fatal("joinedidle")
		}
	}
	if phase.BeginEpoch(67, time.Now().Add(time.Second)) != nil {
		t.Fatal("nextphase")
	}
	transport.readMu.Lock()
	if transport.resetServiceBudget() || transport.rx != 17 {
		t.Fatal("inflightreadreset")
	}
	transport.readMu.Unlock()
	wire.failed = true
	if transport.resetServiceBudget() || transport.rx != 17 || transport.tx != 19 {
		t.Fatal("failedframereplenished")
	}
}

func TestServicePureGuardFramingBeforePrefetch(t *testing.T) {
	stream := append(transactionFrame('C', []byte("SET\x00")), transactionFrame('C', []byte("SET\x00"))...)
	stream = append(stream, transactionFrame('Z', []byte{'I'})...)
	raw := &transactionMemoryConn{input: bytes.NewReader(append(bytes.Clone(stream), transactionFrame('D', transactionRow([]byte{'t'}))...))}
	wire := &databaseFrames{done: true, auth: true, key: true}
	transport := &databaseTransport{raw: raw, guard: wire, ceiling: time.Now().Add(time.Second)}
	wire.source = transactionRawReader{transport: transport}
	if !wire.beginSettings() {
		t.Fatal("settingsphase")
	}
	got := make([]byte, len(stream))
	for n := 0; n < len(got); {
		count, e := transport.Read(got[n:])
		if e != nil {
			t.Fatal(e)
		}
		n += count
	}
	if !bytes.Equal(stream, got) || !wire.complete() {
		t.Fatal("fixedvalidatedframes")
	}
	before := raw.input.Len()
	if n, e := transport.Read(make([]byte, 8192)); n != 0 || e != ErrAdmission || raw.input.Len() != before {
		t.Fatal("unvalidatedprefetch")
	}
	if wire.begin() {
		t.Fatal("failedprefetchrevived")
	}
}

type serviceAckWriter struct {
	hook func()
	bytes.Buffer
}

func (w *serviceAckWriter) Write(b []byte) (int, error) {
	if w.hook != nil {
		w.hook()
	}
	return w.Buffer.Write(b)
}

func TestServicePureOriginalAckBoundSurvivesIdleTransition(t *testing.T) {
	phase, e := servicephase.New(context.Background(), time.Now().Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer phase.Fail()
	if phase.Promote() != nil {
		t.Fatal("promotion")
	}
	command := ServiceCommand{Action: PromoteService}
	var output bytes.Buffer
	if writeServiceAck(&output, phase, command, time.Now().Add(-time.Nanosecond), func() bool { return true }) || output.Len() != 0 {
		t.Fatal("expiredackbecameunboundedidlewrite")
	}
	checks := 0
	writer := &serviceAckWriter{hook: phase.Fail}
	if writeServiceAck(writer, phase, command, time.Now().Add(time.Second), func() bool { checks++; return true }) || checks != 2 {
		t.Fatal("terminalduringwriteacknowledged")
	}
}
