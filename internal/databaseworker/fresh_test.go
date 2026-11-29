// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func freshFixture() FreshRequest {
	v := transactionFixture(RegisterFresh)
	return FreshRequest{Action: BeginFresh, Binding: v.Binding, Key: v.Key}
}

func TestFreshPureMaximumWireWitnessAndOrphanRefusal(t *testing.T) {
	b := freshFixture().Binding
	s := &statecontrol.FreshState{Binding: b, UserID: strings.Repeat("Z", 21), AccessKeyID: strings.Repeat("Z", 20), UserGeneration: ^uint64(0), KeyGeneration: ^uint64(0), AllocationFloor: ^uint64(0)}
	s.Signing.Bytes = bytes.Repeat([]byte{255}, 4172)
	s.Signing.Context.Account = strings.Repeat("9", 12)
	s.Active.Binding.Account = strings.Repeat("9", 12)
	for i := range s.EndpointLifetimes {
		s.EndpointLifetimes[i].Binding.Account = strings.Repeat("9", 12)
	}
	for i := range s.Certificates {
		s.Certificates[i].Binding.Account = strings.Repeat("9", 12)
		s.Certificates[i].DER = bytes.Repeat([]byte{255}, 8192)
	}
	for i := range s.EndpointSecrets {
		s.EndpointSecrets[i].Binding.Account = strings.Repeat("9", 12)
		s.EndpointSecrets[i].Envelope = bytes.Repeat([]byte{255}, 4172)
	}
	for i := range s.Audit {
		s.Audit[i].Binding.Account = strings.Repeat("9", 12)
		s.Audit[i].Canonical = bytes.Repeat([]byte{255}, 2048)
	}
	var packet bytes.Buffer
	// This is a conservative wire-size witness, not an admitted certificate,
	// envelope or provisioned state. No crypto/parser or product engine executes.
	if WriteFreshRequest(&packet, FreshRequest{Action: PrepareFresh, Binding: b, State: s}) != nil || packet.Len() > MaxFreshPayloadBytes+11 {
		t.Fatal("bounded field envelope does not fit fixed packet", packet.Len())
	}
	s.Certificates[0].DER = append(s.Certificates[0].DER, 0)
	packet.Reset()
	if WriteFreshRequest(&packet, FreshRequest{Action: PrepareFresh, Binding: b, State: s}) != ErrAdmission || packet.Len() != 0 {
		t.Fatal("oversized field reached encoding/output")
	}
	f := &databaseTransactions{guard: &pgxDatabase{plan: databasePlan{administrator: true}}, bound: true, binding: b}
	packet.Reset()
	if f.runFresh(context.Background(), freshFixture(), &packet) != nil || f.outer != nil || f.bookkeeping != nil {
		t.Fatal("orphan registration reached source acquisition")
	}
	r, e := ReadFreshResult(&packet, BeginFresh)
	if e != nil || r.Code != FreshRejected || r.Commit != statecontrol.NoCommitAttempt {
		t.Fatal("orphan refusal acknowledgement")
	}
}

func TestFreshPureCanonicalFramesAndUnusedFields(t *testing.T) {
	for _, v := range []FreshRequest{freshFixture(), {Action: PrepareFresh, Binding: freshFixture().Binding, State: &statecontrol.FreshState{Binding: freshFixture().Binding}}, {Action: CommitFresh, Binding: freshFixture().Binding, Time: statecontrol.UTC{Seconds: 253402300799, Nanoseconds: 999999999}}, {Action: AbortFresh, Binding: freshFixture().Binding}} {
		var out bytes.Buffer
		if WriteFreshRequest(&out, v) != nil || out.Bytes()[0] != 'F' {
			t.Fatal("canonical source request refused")
		}
		frame := bytes.Clone(out.Bytes())
		got, e := ReadFreshRequest(bytes.NewReader(frame[1:]))
		if e != nil {
			t.Fatal("canonical request lost")
		}
		var again bytes.Buffer
		if WriteFreshRequest(&again, got) != nil || !bytes.Equal(frame, again.Bytes()) {
			t.Fatal("canonical request changed")
		}
		for _, n := range []int{0, 4, 9, len(frame) - 2} {
			if _, e = ReadFreshRequest(bytes.NewReader(frame[1 : n+1])); e != ErrAdmission {
				t.Fatal("truncated request admitted")
			}
		}
	}
	for _, mutate := range []func(*FreshRequest){func(v *FreshRequest) { v.Action = 0 }, func(v *FreshRequest) { v.Time.Seconds = 1 }, func(v *FreshRequest) { v.State = &statecontrol.FreshState{} }, func(v *FreshRequest) { v.Binding.Account[0] = 'x' }, func(v *FreshRequest) { v.Binding.Environment = [16]byte{} }} {
		v := freshFixture()
		mutate(&v)
		var out bytes.Buffer
		if WriteFreshRequest(&out, v) != ErrAdmission || out.Len() != 0 {
			t.Fatal("unused/invalid request fields emitted")
		}
	}
}

type freshReadWitness struct{ calls int }

func (r *freshReadWitness) Read(b []byte) (int, error) { r.calls++; return 0, io.EOF }

func TestFreshPureHostileLengthAndCanonicalJSONRefuse(t *testing.T) {
	var out bytes.Buffer
	if WriteFreshRequest(&out, freshFixture()) != nil {
		t.Fatal("fixture")
	}
	frame := out.Bytes()[1:]
	for _, n := range []uint32{0, MaxFreshPayloadBytes + 1, 0xffffffff} {
		header := bytes.Clone(frame[:10])
		binary.BigEndian.PutUint32(header[6:10], n)
		witness := &freshReadWitness{}
		if _, e := ReadFreshRequest(io.MultiReader(bytes.NewReader(header), witness)); e != ErrAdmission || witness.calls != 0 {
			t.Fatal("hostile length read body")
		}
	}
	for _, body := range [][]byte{append([]byte(" "), frame[10:]...), bytes.Replace(frame[10:], []byte(`"Action":1`), []byte(`"Action":1,"Action":1`), 1), bytes.Replace(frame[10:], []byte(`"Action":1`), []byte(`"Action":1,"Unknown":0`), 1)} {
		header := bytes.Clone(frame[:10])
		size := len(body)
		if size > MaxFreshPayloadBytes {
			t.Fatal("fixture bound")
		}
		binary.BigEndian.PutUint32(header[6:10], uint32(size))
		if _, e := ReadFreshRequest(bytes.NewReader(append(header, body...))); e != ErrAdmission {
			t.Fatal("noncanonical JSON admitted")
		}
	}
}

func TestFreshPureStagingNeverImpliesCommit(t *testing.T) {
	for _, v := range []FreshResult{{BeginFresh, FreshStaged, statecontrol.NoCommitAttempt}, {PrepareFresh, FreshStaged, statecontrol.NoCommitAttempt}, {CommitFresh, FreshCommitted, statecontrol.Committed}, {AbortFresh, FreshAborted, statecontrol.RolledBack}, {CommitFresh, FreshUnknown, statecontrol.CommitUnknown}, {CommitFresh, FreshUnusable, statecontrol.Committed}} {
		var out bytes.Buffer
		if WriteFreshResult(&out, v) != nil {
			t.Fatal("fixed acknowledgement refused")
		}
		got, e := ReadFreshResult(&out, v.Action)
		if e != nil || got != v {
			t.Fatal("acknowledgement changed")
		}
	}
	for _, v := range []FreshResult{{BeginFresh, FreshCommitted, statecontrol.Committed}, {PrepareFresh, FreshStaged, statecontrol.Committed}, {CommitFresh, FreshStaged, statecontrol.NoCommitAttempt}, {CommitFresh, FreshUnknown, statecontrol.RolledBack}, {AbortFresh, FreshAborted, statecontrol.NoCommitAttempt}} {
		var out bytes.Buffer
		if WriteFreshResult(&out, v) != ErrAdmission || out.Len() != 0 {
			t.Fatal("stage/commit ambiguity emitted")
		}
	}
	if freshFailure(statecontrol.Outcome{Commit: statecontrol.CommitUnknown}, statecontrol.ErrCleanup) != FreshUnknown || freshFailure(statecontrol.Outcome{Commit: statecontrol.Committed}, statecontrol.ErrRejected) != FreshUnusable {
		t.Fatal("failure classification lost known outcome")
	}
}
