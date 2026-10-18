// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Independent literal ABI producer, not the decoder's constants/structure.
func fdTableVector(fd, kind, flags int32, path string) []byte {
	b := make([]byte, (368+len(path)+1+7)&^7)
	binary.LittleEndian.PutUint32(b[:4], uint32(len(b)))
	binary.LittleEndian.PutUint32(b[4:8], uint32(kind))
	binary.LittleEndian.PutUint32(b[8:12], uint32(fd))
	binary.LittleEndian.PutUint32(b[16:20], uint32(flags))
	binary.LittleEndian.PutUint16(b[336:338], 1)
	copy(b[368:], path)
	return b
}
func TestFDTableIndependentABIAndBounds(t *testing.T) {
	var good []byte
	for _, fd := range []int32{-5, -1, -2} {
		good = append(good, fdTableVector(fd, 1, 1, "/synthetic-private-canary")...)
	}
	for fd := int32(0); fd < 64; fd++ {
		good = append(good, fdTableVector(fd, 3, 1, "")...)
	}
	v, e := parseFDTable(good)
	if e != nil || v.n != 67 || v.rows[3] != (fdTableEntry{0, 3, 1}) || v.rows[66].fd != 63 {
		t.Fatal("literal ABI or inclusive real-descriptor limit")
	}
	if strings.Contains(fmt.Sprintf("%v %#v %v %#v", v, v, v.rows[0], v.rows[0]), "canary") || strings.Contains(fmt.Sprintf("%#v", v), "rows") {
		t.Fatal("raw/private inventory formatting")
	}
	full := append([]byte{}, good...)
	full = append(full, fdTableVector(64, 3, 1, "")...)
	if got, e := parseFDTable(full); e == nil || got != (fdTable{}) {
		t.Fatal("65th descriptor or partial result")
	}
	// All six pseudo-vnodes plus 64 full 1392-byte records fit fixed scratch.
	var max []byte
	for fd := int32(-6); fd < 0; fd++ {
		max = append(max, fdTableVector(fd, 1, 1, strings.Repeat("p", 1023))...)
	}
	for fd := int32(0); fd < 64; fd++ {
		max = append(max, fdTableVector(fd, 1, 1, strings.Repeat("p", 1023))...)
	}
	if got, e := parseFDTable(max); e != nil || got.n != 70 || len(max) != 97440 {
		t.Fatal("inclusive full-record/table bounds")
	}
}
func TestFDTableRejectsMalformedAndReturnsZero(t *testing.T) {
	base := fdTableVector(0, 3, 1, "")
	bad := [][]byte{nil, {}, make([]byte, fdTableBytes+1), base[:375], append(bytes.Clone(base), 1), append(bytes.Clone(base), base...), fdTableVector(-7, 1, 1, ""), fdTableVector(-1, 3, 1, ""), fdTableVector(0, 0, 1, ""), fdTableVector(0, 6, 1, ""), fdTableVector(0, 17, 1, ""), fdTableVector(0, 255, 1, ""), fdTableVector(0, 3, -1, ""), fdTableVector(0, 3, 0x8000, "")}
	bad = append(bad, append(fdTableVector(-1, 1, 1, ""), fdTableVector(-1, 1, 1, "")...))
	bad = append(bad, append(bytes.Clone(base), fdTableVector(-1, 1, 1, "")...))
	bad = append(bad, append(fdTableVector(2, 3, 1, ""), fdTableVector(1, 3, 1, "")...))
	for _, size := range []uint32{0, 368, 375, 377, 1384, 1393, 0xffffffff} {
		b := bytes.Clone(base)
		binary.LittleEndian.PutUint32(b[:4], size)
		bad = append(bad, b)
	}
	for _, offset := range []int{336, 337, 369, 375} {
		b := bytes.Clone(base)
		b[offset] ^= 2
		bad = append(bad, b)
	}
	b := bytes.Clone(base)
	copy(b[368:], "no-nul!!")
	bad = append(bad, b)
	// An overlong packed record with an earlier NUL is not canonical packing.
	b = append(bytes.Clone(base), make([]byte, 8)...)
	binary.LittleEndian.PutUint32(b[:4], uint32(len(b)))
	bad = append(bad, b)
	for i, b := range bad {
		if v, e := parseFDTable(b); e == nil || v != (fdTable{}) {
			t.Fatalf("hostile vector %d admitted/partial", i)
		}
	}
}
func TestFDTableCaptureSingleCallAndActualReturn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	good := fdTableVector(0, 3, 1, "")
	count := 0
	v, e := captureFDTable(ctx, func(b []byte) (int, error) {
		count++
		if len(b) != 98304 {
			t.Fatal("fixed acquisition scratch")
		}
		return copy(b, good), nil
	})
	if e != nil || v.n != 1 || count != 1 {
		t.Fatal("one real acquisition")
	}
	for _, n := range []int{-1, 0, 98305} {
		if v, e := captureFDTable(ctx, func([]byte) (int, error) { return n, nil }); e == nil || v != (fdTable{}) {
			t.Fatal("impossible count")
		}
	}
	if v, e := captureFDTable(ctx, func(b []byte) (int, error) { copy(b, good); return len(good), errClient }); e == nil || v != (fdTable{}) {
		t.Fatal("partial error")
	}
	for _, invalid := range []context.Context{nil, context.Background()} {
		if _, e := captureFDTable(invalid, func([]byte) (int, error) { t.Fatal("invalid context acquired"); return 0, nil }); e == nil {
			t.Fatal("context")
		}
	}
	type result struct {
		table fdTable
		err   error
	}
	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan result, 1)
	go func() {
		v, e := captureFDTable(ctx, func(b []byte) (int, error) { close(entered); <-release; return copy(b, good), nil })
		returned <- result{v, e}
	}()
	<-entered
	cancel()
	runtime.GC()
	select {
	case <-returned:
		t.Fatal("fabricated synchronous callback completion")
	default:
	}
	close(release)
	if got := <-returned; got.err == nil || got.table != (fdTable{}) {
		t.Fatal("late success after cancellation")
	}
}
