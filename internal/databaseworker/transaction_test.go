// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func transactionFixture(action TransactionAction) TransactionRequest {
	v := TransactionRequest{Action: action, Binding: statecontrol.Binding{Environment: [16]byte{1}, Account: [12]byte{'0', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0'}}}
	if action == RegisterFresh || action == ReserveAttempt {
		v.Key.ID = [16]byte{2}
	}
	if action == RegisterFresh {
		v.Key.Slot = 4096
	}
	if action == RegisterFresh || action == AdvanceTime {
		v.Time = statecontrol.UTC{Seconds: 253402300799, Nanoseconds: 999999999}
	}
	return v
}
func TestTransactionPureRequestLiteralAndUnusedFields(t *testing.T) {
	v := transactionFixture(LoadState)
	var out bytes.Buffer
	if WriteTransactionRequest(&out, v) != nil {
		t.Fatal("encode fixed load request")
	}
	want, _ := hex.DecodeString("5441455458010401000000000000000000000000000000303031323334353637383930")
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatal("private literal request changed")
	}
	for action := RegisterFresh; action <= LoadState; action++ {
		v = transactionFixture(action)
		out.Reset()
		if WriteTransactionRequest(&out, v) != nil {
			t.Fatal("encode admitted request")
		}
		wire := out.Bytes()
		got, e := ReadTransactionRequest(bytes.NewReader(wire[1:]))
		if e != nil || got != v {
			t.Fatal("fixed request decode")
		}
		for i := 1; i < len(wire); i++ {
			if _, e := ReadTransactionRequest(bytes.NewReader(wire[1:i])); e != ErrAdmission {
				t.Fatal("truncated request accepted")
			}
		}
	}
	for _, mutate := range []func(*TransactionRequest){func(v *TransactionRequest) { v.Action = 0 }, func(v *TransactionRequest) { v.Binding.Environment = [16]byte{} }, func(v *TransactionRequest) { v.Binding.Account[0] = 'x' }, func(v *TransactionRequest) { v.Key.ID = [16]byte{9} }, func(v *TransactionRequest) { v.Time.Seconds = 1 }} {
		bad := transactionFixture(LoadState)
		mutate(&bad)
		out.Reset()
		if WriteTransactionRequest(&out, bad) != ErrAdmission || out.Len() != 0 {
			t.Fatal("noncanonical load request emitted")
		}
	}
}
func TestTransactionPureOutcomesSuppressInvalidCommitAndPayload(t *testing.T) {
	for action := RegisterFresh; action <= LoadState; action++ {
		for _, pair := range []struct {
			code   TransactionCode
			commit statecontrol.CommitState
		}{{TransactionOK, statecontrol.Committed}, {TransactionRejected, statecontrol.RolledBack}, {TransactionUnknown, statecontrol.CommitUnknown}, {TransactionCleanup, statecontrol.NoCommitAttempt}, {TransactionUnusable, statecontrol.Committed}} {
			v := TransactionResult{Action: action, Code: pair.code, Commit: pair.commit}
			if pair.code == TransactionOK && action == AdvanceTime {
				v.Time = statecontrol.UTC{Seconds: 253402300799, Nanoseconds: 999999999}
			}
			if pair.code == TransactionOK && action == ReserveAttempt {
				v.Ordinal = 16777216
			}
			var out bytes.Buffer
			if WriteTransactionResult(&out, v) != nil {
				t.Fatal("valid bounded outcome refused")
			}
			got, e := ReadTransactionResult(&out, action)
			if e != nil || got != v {
				t.Fatal("outcome mismatch")
			}
		}
	}
	for _, v := range []TransactionResult{{Action: LoadState, Code: TransactionOK}, {Action: LoadState, Code: TransactionUnknown, Commit: statecontrol.Committed}, {Action: ReserveAttempt, Code: TransactionRejected, Ordinal: 1}, {Action: AdvanceTime, Code: TransactionOK, Commit: statecontrol.Committed, Time: statecontrol.UTC{Nanoseconds: 1000000000}}} {
		var out bytes.Buffer
		if WriteTransactionResult(&out, v) != ErrAdmission || out.Len() != 0 {
			t.Fatal("invalid commit/payload pairing emitted")
		}
	}
}

func transactionFrame(kind byte, body []byte) []byte {
	out := make([]byte, 5+len(body))
	out[0] = kind
	binary.BigEndian.PutUint32(out[1:5], uint32(4+len(body)))
	copy(out[5:], body)
	return out
}
func transactionDescription(name string, oid uint32) []byte {
	b := []byte{0, 1}
	b = append(b, []byte(name)...)
	b = append(b, 0)
	tail := make([]byte, 18)
	binary.BigEndian.PutUint32(tail[6:10], oid)
	binary.BigEndian.PutUint16(tail[10:12], 0xffff)
	binary.BigEndian.PutUint32(tail[12:16], 0xffffffff)
	return append(b, tail...)
}
func transactionRow(value []byte) []byte {
	b := make([]byte, 6+len(value))
	binary.BigEndian.PutUint16(b[:2], 1)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(value)))
	copy(b[6:], value)
	return b
}
func TestTransactionPurePredecodeProfilesAndLargeBytea(t *testing.T) {
	p := transactionProjection{columns: []transactionColumn{{name: "document", oid: 17, width: 524290}}, rows: 2, tag: "SELECT", status: 'T'}
	if !p.valid() {
		t.Fatal("admitted raw policy hex envelope refused")
	}
	value := append([]byte(`\x`), bytes.Repeat([]byte{'a'}, 524288)...)
	var stream []byte
	stream = append(stream, transactionFrame('T', transactionDescription("document", 17))...)
	stream = append(stream, transactionFrame('D', transactionRow(value))...)
	stream = append(stream, transactionFrame('C', []byte("SELECT 1\x00"))...)
	stream = append(stream, transactionFrame('Z', []byte{'T'})...)
	r := &transactionFrames{source: bytes.NewReader(stream), auth: true, key: true, done: true}
	if !r.prepare(p) {
		t.Fatal("fixed source profile")
	}
	p.columns[0].width = 1
	if _, e := io.ReadFull(r, make([]byte, len(stream))); e != nil || !r.complete() {
		t.Fatal("bounded stream or detached profile failed")
	}
	if r.prepare(transactionProjection{columns: []transactionColumn{{name: "document", oid: 17, width: 524290}}, rows: 4097, tag: "SELECT", status: 'T'}) {
		t.Fatal("oversized aggregate profile accepted")
	}
}
func TestTransactionPureHostileCountsLengthsAndRowsRefuse(t *testing.T) {
	p := transactionProjection{columns: []transactionColumn{{name: "ok", oid: 16, width: 1}}, rows: 1, tag: "SELECT", status: 'T'}
	for _, body := range [][]byte{{255, 255}, {0, 1, 255, 255, 255, 254}, {0, 1, 255, 255, 255, 255}, {0, 1, 0, 0, 0, 2, 't', 't'}} {
		r := &transactionFrames{auth: true, key: true, done: true}
		if !r.prepare(p) {
			t.Fatal("profile")
		}
		if !r.accept('T', transactionDescription("ok", 16)) {
			t.Fatal("description")
		}
		if r.accept('D', body) {
			t.Fatal("hostile nested count/length/null accepted")
		}
	}
	for _, mutate := range []func(*transactionFrames){func(r *transactionFrames) { r.rows = 1 }, func(r *transactionFrames) { r.command = true }} {
		r := &transactionFrames{auth: true, key: true, done: true}
		r.prepare(p)
		r.accept('T', transactionDescription("ok", 16))
		mutate(r)
		if r.accept('D', transactionRow([]byte{'t'})) {
			t.Fatal("extra/out-of-order row accepted")
		}
	}
	header := []byte{'D', 0xff, 0xff, 0xff, 0xff}
	r := &transactionFrames{source: bytes.NewReader(header), auth: true, key: true, done: true}
	r.prepare(p)
	if n, e := r.Read(make([]byte, 1)); n != 0 || e != ErrAdmission {
		t.Fatal("hostile frame size reached decoder")
	}
	if r.prepare(p) {
		t.Fatal("poisoned reader revived")
	}
}
func TestTransactionPureExactAcknowledgementAndServerError(t *testing.T) {
	for _, tag := range []string{"COMMIT\x00", "ROLLBACK\x00"} {
		r := &transactionFrames{auth: true, key: true, done: true}
		if !r.prepare(transactionProjection{tag: "COMMIT", status: 'I'}) || !r.accept('C', []byte(tag)) || !r.accept('Z', []byte{'I'}) {
			t.Fatal("exact terminal acknowledgement refused")
		}
	}
	r := &transactionFrames{auth: true, key: true, done: true}
	r.prepare(transactionProjection{tag: "COMMIT", status: 'I'})
	if r.accept('C', []byte("SELECT 1\x00")) || r.accept('Z', []byte{'I'}) {
		t.Fatal("missing/foreign COMMIT accepted")
	}
	errorBody := []byte("SERROR\x00C23505\x00Mbounded private message\x00\x00")
	if !transactionError(errorBody) || transactionError(append(errorBody, 0)) {
		t.Fatal("bounded error grammar")
	}
	r = &transactionFrames{auth: true, key: true, done: true}
	r.prepare(transactionProjection{tag: "INSERT 0 1", status: 'T'})
	if !r.accept('E', errorBody) || !r.accept('Z', []byte{'E'}) {
		t.Fatal("bounded server rejection failed")
	}
	if r.accept('C', []byte("INSERT 0 1\x00")) {
		t.Fatal("error became a successful command")
	}
}

func TestTransactionPureOriginalPrefetchCannotBlockOrResetAccounting(t *testing.T) {
	profile := transactionProjection{tag: "BEGIN", status: 'T'}
	tx := &databaseTransport{transaction: true, frames: &transactionFrames{done: true}, ceiling: time.Now().Add(30 * time.Second), rx: 17, tx: 19}
	tx.readMu.Lock()
	if tx.prepareTransaction(profile) || tx.rx != 17 || tx.tx != 19 {
		t.Fatal("in-flight read reset accounting")
	}
	tx.readMu.Unlock()
	tx.writeMu.Lock()
	if tx.prepareTransaction(profile) || tx.rx != 17 || tx.tx != 19 {
		t.Fatal("in-flight write reset accounting")
	}
	tx.writeMu.Unlock()
	if !tx.prepareTransaction(profile) || tx.rx != 0 || tx.tx != 0 {
		t.Fatal("joined original phase did not reset")
	}
}

type transactionMemoryConn struct {
	backendFakeConn
	input *bytes.Reader
}

func (m *transactionMemoryConn) Read(b []byte) (int, error) { return m.input.Read(b) }

func TestTransactionPureValidationPrecedesDriverPrefetch(t *testing.T) {
	stream := append(transactionFrame('C', []byte("BEGIN\x00")), transactionFrame('Z', []byte{'T'})...)
	// Simulate unsolicited bytes following Ready. A background reader above
	// transport may read ahead, but cannot buffer these as a future response.
	extra := transactionFrame('D', transactionRow([]byte{'t'}))
	raw := &transactionMemoryConn{input: bytes.NewReader(append(bytes.Clone(stream), extra...))}
	wire := &transactionFrames{done: true}
	tx := &databaseTransport{raw: raw, transaction: true, frames: wire, ceiling: time.Now().Add(30 * time.Second)}
	wire.source = transactionRawReader{transport: tx}
	if !tx.prepareTransaction(transactionProjection{tag: "BEGIN", status: 'T'}) {
		t.Fatal("original response phase")
	}
	got := make([]byte, len(stream))
	if _, e := io.ReadFull(tx, got); e != nil || !bytes.Equal(got, stream) || !wire.complete() || tx.rx != len(stream) {
		t.Fatal("validated original frames")
	}
	if n, e := tx.Read(make([]byte, 8192)); n != 0 || e != ErrAdmission || raw.input.Len() != len(extra) || tx.rx != len(stream) {
		t.Fatal("unsolicited data reached prefetch or changed accounting")
	}
	if tx.prepareTransaction(transactionProjection{tag: "COMMIT", status: 'I'}) {
		t.Fatal("prefetch refusal revived in a new profile")
	}
}
func TestTransactionPureDiscoveryContextAndNullActivation(t *testing.T) {
	v := transactionFixture(LoadState)
	v.Action = DiscoverState
	v.Binding.Environment = [16]byte{}
	var out bytes.Buffer
	if WriteTransactionRequest(&out, v) != nil {
		t.Fatal("account-only discovery refused")
	}
	got, e := ReadTransactionRequest(bytes.NewReader(out.Bytes()[1:]))
	if e != nil || got != v {
		t.Fatal("discovery encoding")
	}
	result := TransactionResult{Action: DiscoverState, Code: TransactionOK, Commit: statecontrol.Committed, Binding: transactionFixture(LoadState).Binding}
	out.Reset()
	if WriteTransactionResult(&out, result) != nil {
		t.Fatal("discovered metadata refused")
	}
	decoded, e := ReadTransactionResult(&out, DiscoverState)
	if e != nil || decoded != result {
		t.Fatal("discovery result")
	}
	if DurableActivationAvailable() {
		t.Fatal("null catalog admitted")
	}
}
