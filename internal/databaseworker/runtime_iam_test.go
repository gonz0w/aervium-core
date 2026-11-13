// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Literal public metadata and in-memory frame parsing only; no pgx connection,
// credential parser, crypto, worker/native process or filesystem effects.
func TestRuntimeIAMPureDocumentBatchAndBounds(t *testing.T) {
	docs := make([]statecontrol.PublicDocument, 100)
	for i := range docs {
		docs[i] = statecontrol.PublicDocument{Query: statecontrol.DocumentQuery{Kind: statecontrol.RoleTrustDocument, OwnerID: fmt.Sprintf("AROA%017d", i)}, Raw: strings.Repeat("<", 4096)}
	}
	docs[0].Raw = strings.Repeat("x", statecontrol.MaxPublicDocumentBytes)
	var b bytes.Buffer
	if e := WritePublicDocuments(&b, docs); e != nil {
		t.Fatal(e)
	}
	raw := append([]byte(nil), b.Bytes()...)
	b.WriteByte('V')
	got, e := ReadPublicDocuments(&b)
	if e != nil || !reflect.DeepEqual(got, docs) || b.Len() != 1 || b.Bytes()[0] != 'V' {
		t.Fatal("single batch/original byte order/framing")
	}
	for _, mode := range []string{"count", "oversize", "truncated", "queryjson", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			wire := append([]byte(nil), raw...)
			switch mode {
			case "count":
				binary.BigEndian.PutUint16(wire[5:7], 101)
			case "oversize":
				binary.BigEndian.PutUint32(wire[9:13], 262145)
			case "truncated":
				wire = wire[:len(wire)-1]
			case "queryjson":
				wire[13] = ' '
			case "duplicate":
				copydocs := append([]statecontrol.PublicDocument(nil), docs...)
				copydocs[1].Query = copydocs[0].Query
				var out bytes.Buffer
				if WritePublicDocuments(&out, copydocs) != ErrAdmission || out.Len() != 0 {
					t.Fatal("duplicate wrote bytes")
				}
				return
			}
			if _, e := ReadPublicDocuments(bytes.NewReader(wire)); e != ErrAdmission {
				t.Fatal("hostile frame accepted")
			}
		})
	}
	docs[0].Raw = strings.Repeat("x", 262145)
	b.Reset()
	if WritePublicDocuments(&b, docs) != ErrAdmission || b.Len() != 0 {
		t.Fatal("oversized raw wrote bytes")
	}
}
func TestRuntimeIAMPureBusinessKnowledgeAndStages(t *testing.T) {
	binding := transactionFixture(LoadState).Binding
	for _, action := range []ReadAction{PlanMutation, ProposeMutation} {
		for _, code := range []string{"NoSuchEntity", "DeleteConflict", "InternalFailure"} {
			v := ReadResult{Action: action, Code: ReadDenied, Commit: statecontrol.NoCommitAttempt, ErrorCode: code}
			var b bytes.Buffer
			if WriteReadResult(&b, v) != nil {
				t.Fatal("business error write")
			}
			got, e := ReadReadResult(&b, action)
			if e != nil || got != v {
				t.Fatal("business error knowledge")
			}
		}
	}
	for _, v := range []ReadResult{{Action: PrepareMutation, Code: ReadCommitted, Commit: statecontrol.Committed}, {Action: CommitMutation, Code: ReadStaged}, {Action: LoadIAM, Code: ReadDenied, ErrorCode: "NoSuchEntity"}, {Action: PlanMutation, Code: ReadDenied, ErrorCode: "arbitrary"}} {
		var b bytes.Buffer
		if WriteReadResult(&b, v) != ErrAdmission || b.Len() != 0 {
			t.Fatal("false stage knowledge")
		}
	}
	q := ReadRequest{Action: PlanMutation, Binding: binding, Mutation: &statecontrol.MutationInput{CredentialID: strings.Repeat("X", 128)}}
	var b bytes.Buffer
	if WriteReadRequest(&b, q) != nil {
		t.Fatal("public unknown request ID incorrectly became transport failure")
	}
	q.Mutation.CredentialID += "X"
	b.Reset()
	if WriteReadRequest(&b, q) != ErrAdmission {
		t.Fatal("public ID bound")
	}
	q = ReadRequest{Action: CommitMutation, Binding: binding, Completion: &statecontrol.MutationCompletion{Envelope: []byte{1}}}
	if WriteReadRequest(&b, q) != ErrAdmission {
		t.Fatal("repeated envelope on commit")
	}
}
func TestRuntimeIAMPureExactUpdateDeleteFraming(t *testing.T) {
	for _, tag := range []string{"UPDATE 1", "DELETE 1"} {
		r := &transactionFrames{auth: true, key: true, done: true}
		if !r.prepare(transactionProjection{tag: tag, status: 'T'}) || !r.accept('C', append([]byte(tag), 0)) || !r.accept('Z', []byte{'T'}) || !r.complete() {
			t.Fatal("fixed one-row DML cannot reach pgx")
		}
		r = &transactionFrames{auth: true, key: true, done: true}
		if !r.prepare(transactionProjection{tag: tag, status: 'T'}) || r.accept('C', []byte(strings.Replace(tag, "1", "0", 1)+"\x00")) {
			t.Fatal("wrong row count accepted")
		}
	}
	for _, tag := range []string{"UPDATE 0", "UPDATE 2", "DELETE 1000", "DELETE", "UPDATE 1\x00"} {
		if (transactionProjection{tag: tag, status: 'T'}).valid() {
			t.Fatal("server-selected command accepted")
		}
	}
}
