// SPDX-License-Identifier: BSD-3-Clause
package catalogwire

import (
	"bytes"
	"encoding/binary"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"io"
	"strconv"
	"testing"
)

func fullPureFrame(k byte, b []byte) []byte {
	out := make([]byte, 5+len(b))
	out[0] = k
	binary.BigEndian.PutUint32(out[1:], uint32(len(b)+4))
	copy(out[5:], b)
	return out
}
func fullPureDescription(q catalogscope.QuerySpec) []byte {
	b := []byte{byte(len(q.Columns) >> 8), byte(len(q.Columns))}
	for _, c := range q.Columns {
		b = append(b, []byte(c.Name)...)
		b = append(b, 0)
		f := make([]byte, 18)
		binary.BigEndian.PutUint32(f[6:], c.OID)
		binary.BigEndian.PutUint16(f[10:], 0xffff)
		binary.BigEndian.PutUint32(f[12:], 0xffffffff)
		b = append(b, f...)
	}
	return b
}
func fullPureResponse() []byte {
	var out []byte
	add := func(k byte, b []byte) { out = append(out, fullPureFrame(k, b)...) }
	for _, phase := range fullSequence {
		switch phase {
		case -1:
			add('R', []byte{0, 0, 0, 0})
			add('K', []byte{0, 0, 0, 1, 0, 0, 0, 2})
			add('Z', []byte{'I'})
		case -2, -3:
			for range 2 {
				add('C', []byte("SET\x00"))
			}
			status := byte('T')
			if phase == -2 {
				status = 'I'
			}
			add('Z', []byte{status})
		case -4:
			add('C', []byte("BEGIN\x00"))
			add('Z', []byte{'T'})
		case -5:
			add('C', []byte("ROLLBACK\x00"))
			add('Z', []byte{'I'})
		default:
			q, _ := fullWireSpec(phase)
			add('T', fullPureDescription(q))
			add('C', []byte("SELECT 0\x00"))
			add('Z', []byte{'T'})
		}
	}
	return out
}
func TestFullQualificationPureWireSequence(t *testing.T) {
	data := fullPureResponse()
	r := NewFullReader(bytes.NewReader(data))
	out, e := io.ReadAll(r)
	if e != nil || !bytes.Equal(out, data) || !r.Complete() {
		t.Fatal("full fixed wire", e, r.base.step)
	}
	r = NewFullReader(bytes.NewReader(append(data, 'x')))
	if _, e = io.ReadAll(r); e == nil || r.Complete() {
		t.Fatal("trailing bytes")
	}
	r = NewFullReader(bytes.NewReader(data[:len(data)-1]))
	if _, e = io.ReadAll(r); e == nil || r.Complete() {
		t.Fatal("truncated final")
	}
	// Declared message size refuses before reading body; no socket or decoder.
	h := []byte{'R', 0, 0, 0, 0}
	binary.BigEndian.PutUint32(h[1:], FullBodyBytes+5)
	r = NewFullReader(bytes.NewReader(h))
	if _, e = io.ReadAll(r); e == nil {
		t.Fatal("oversized body")
	}
}
func TestFullQualificationPureWireRowsAndBounds(t *testing.T) {
	q, _ := catalogscope.FullQuerySpec(12, false)
	var b []byte
	b = append(b, byte(len(q.Columns)>>8), byte(len(q.Columns)))
	for _, c := range q.Columns {
		v := "x"
		if c.OID == 16 {
			v = "f"
		}
		if c.OID == 20 {
			v = "-1"
		}
		n := len(v)
		b = append(b, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		b = append(b, v...)
	}
	if !fullWireRow(b, q) {
		t.Fatal("typed R01 int8")
	}
	bad := append([]byte(nil), b...)
	binary.BigEndian.PutUint32(bad[2:], 0x7fffffff)
	if fullWireRow(bad, q) {
		t.Fatal("declared field allocation")
	}
	sqlBytes := 0
	maxRow := 0
	for i := 0; i < 36; i++ {
		spec, ok := catalogscope.FullQuerySpec(i, false)
		if !ok {
			t.Fatal(i)
		}
		sqlBytes += len(spec.SQL) + 6
		row := 2
		for _, c := range spec.Columns {
			if c.MaxBytes < 1 || c.MaxBytes > FullBodyBytes {
				t.Fatal("width")
			}
			row += 4 + c.MaxBytes
		}
		if row > maxRow {
			maxRow = row
		}
	}
	// 39 timeout pairs plus BEGIN/ROLLBACK/startup headers and values. This is a
	// fixed send arithmetic ceiling, not measured native bandwidth/row acceptance.
	sqlBytes += 39*256 + 4096
	if sqlBytes > FullSendBytes || maxRow > FullBodyBytes {
		t.Fatal("fixed source budgets", strconv.Itoa(sqlBytes), maxRow)
	}
}
