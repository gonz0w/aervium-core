// SPDX-License-Identifier: BSD-3-Clause
package catalogwire

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/gonz0w/aervium-core/internal/catalogscope"
)

// Fixed FULL engineering budgets only, never native row/RSS acceptance.
const FullReceiveBytes = 16 * 1024 * 1024
const FullSendBytes = 512 * 1024
const FullBodyBytes = 540672
const FullFrames = 32768

func WrapFull(ctx context.Context, raw net.Conn) (*Transport, error) { return wrap(ctx, raw, true) }
func (c *Transport) receiveLimit() int {
	if c.rxLimit == 0 {
		return ReceiveBytes
	}
	return c.rxLimit
}
func (c *Transport) sendLimit() int {
	if c.txLimit == 0 {
		return SendBytes
	}
	return c.txLimit
}

var fullSequence = func() []int {
	out := []int{-1, -2, -4, -3, 0}
	for i := 1; i <= 36; i++ {
		out = append(out, -3, i)
	}
	return append(out, -3, -5)
}()

// FullReader uses the same startup/control grammar as Reader, but ONLY the
// compiled FULL query sequence. Complete bodies are checked below driver decode.
// It accepts no caller profile, SQL, limits or mutable schema.
type FullReader struct {
	base                         Reader
	buf                          []byte
	start, end, received, frames int
	failed                       bool
}

func NewFullReader(source io.Reader) *FullReader {
	return &FullReader{base: Reader{source: source}, buf: make([]byte, 5+FullBodyBytes)}
}
func (r *FullReader) Complete() bool {
	return r != nil && !r.failed && r.base.step == len(fullSequence) && r.start == r.end
}
func (r *FullReader) Read(dst []byte) (int, error) {
	if r == nil || r.failed {
		return 0, ErrWire
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if r.start == r.end {
		if r.base.step == len(fullSequence) {
			var b [1]byte
			n, e := r.base.source.Read(b[:])
			if n == 0 && e == io.EOF {
				return 0, io.EOF
			}
			r.failed = true
			return 0, ErrWire
		}
		if !r.load() {
			r.failed = true
			return 0, ErrWire
		}
	}
	n := copy(dst, r.buf[r.start:r.end])
	r.start += n
	return n, nil
}
func (r *FullReader) fill(dst []byte) bool {
	if r.base.source == nil || len(dst) > FullReceiveBytes-r.received {
		return false
	}
	for len(dst) > 0 {
		n, e := r.base.source.Read(dst)
		if n < 0 || n > len(dst) {
			return false
		}
		r.received += n
		if e != nil || n == 0 {
			return false
		}
		dst = dst[n:]
	}
	return true
}
func (r *FullReader) load() bool {
	if r.base.step >= len(fullSequence) || r.frames >= FullFrames || !r.fill(r.buf[:5]) {
		return false
	}
	n := binary.BigEndian.Uint32(r.buf[1:5])
	if n < 4 || n > 4+FullBodyBytes {
		return false
	}
	size := int(n) - 4
	phase := fullSequence[r.base.step]
	kind := r.buf[0]
	if phase >= 0 {
		q, ok := fullWireSpec(phase)
		if !ok {
			return false
		}
		descriptionBytes, rowBytes := 2, 2
		for _, c := range q.Columns {
			descriptionBytes += len(c.Name) + 19
			rowBytes += 4 + c.MaxBytes
		}
		if kind == 'T' && size > descriptionBytes || kind == 'D' && size > rowBytes {
			return false
		}
	}
	if !r.fill(r.buf[5:5+size]) || !r.accept(kind, r.buf[5:5+size], phase) {
		return false
	}
	r.frames++
	r.start, r.end = 0, 5+size
	return true
}
func fullWireSpec(phase int) (catalogscope.QuerySpec, bool) {
	if phase == 0 {
		q := catalogscope.QuerySpec{MaxRows: 2}
		for _, f := range shapes[0].fields {
			q.Columns = append(q.Columns, catalogscope.ColumnSpec{Name: f.name, OID: f.oid, MaxBytes: 1})
		}
		return q, true
	}
	return catalogscope.FullQuerySpec(phase-1, false)
}
func (r *FullReader) accept(kind byte, b []byte, phase int) bool {
	if phase < 0 || kind == 'S' {
		return r.base.accept(kind, b, phase)
	}
	q, ok := fullWireSpec(phase)
	if !ok {
		return false
	}
	switch kind {
	case 'T':
		if r.base.description || r.base.commands != 0 {
			return false
		}
		s := shape{}
		for _, c := range q.Columns {
			s.fields = append(s.fields, field{name: c.Name, oid: c.OID})
		}
		if !description(b, s) {
			return false
		}
		r.base.description = true
		return true
	case 'D':
		if !r.base.description || r.base.commands != 0 || r.base.rows >= q.MaxRows || !fullWireRow(b, q) {
			return false
		}
		r.base.rows++
		return true
	case 'C':
		if !r.base.description || r.base.commands != 0 || !bytes.Equal(b, []byte("SELECT "+strconv.Itoa(r.base.rows)+"\x00")) {
			return false
		}
		r.base.commands = 1
		return true
	case 'Z':
		if r.base.commands != 1 || len(b) != 1 || b[0] != 'T' {
			return false
		}
		r.base.next()
		return true
	default:
		return false
	}
}
func fullWireRow(b []byte, q catalogscope.QuerySpec) bool {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(q.Columns) {
		return false
	}
	b = b[2:]
	for _, c := range q.Columns {
		if len(b) < 4 {
			return false
		}
		n := binary.BigEndian.Uint32(b)
		b = b[4:]
		if n == 0xffffffff {
			if !c.Nullable {
				return false
			}
			continue
		}
		width := c.MaxBytes
		if width < 1 || width > FullBodyBytes || n > uint32(width) || n > FullBodyBytes || int(n) > len(b) {
			return false
		}
		v := b[:int(n)]
		b = b[int(n):]
		switch c.OID {
		case 16:
			if !bytes.Equal(v, []byte("t")) && !bytes.Equal(v, []byte("f")) {
				return false
			}
		case 20:
			x, e := strconv.ParseInt(string(v), 10, 64)
			if e != nil || strconv.FormatInt(x, 10) != string(v) {
				return false
			}
		case 25:
			for _, x := range v {
				if x < 32 || x > 126 {
					return false
				}
			}
			if strings.HasSuffix(c.Name, "_hex") {
				if len(v)%2 != 0 {
					return false
				}
				for _, x := range v {
					if !(x >= '0' && x <= '9' || x >= 'a' && x <= 'f') {
						return false
					}
				}
			}
		default:
			return false
		}
	}
	return len(b) == 0
}

type fullTransportRaw struct{ owner *Transport }

func (r fullTransportRaw) Read(b []byte) (int, error) { return r.owner.readOriginal(b) }
func (c *Transport) Read(b []byte) (int, error) {
	if c.fullReader == nil {
		return c.readOriginal(b)
	}
	c.fullReadMu.Lock()
	defer c.fullReadMu.Unlock()
	return c.fullReader.Read(b)
}
func (c *Transport) FullComplete() bool {
	if !c.fullReadMu.TryLock() {
		return false
	}
	defer c.fullReadMu.Unlock()
	return c.fullReader != nil && c.fullReader.Complete()
}
