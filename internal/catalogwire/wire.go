// Package catalogwire provides isolated pre-decode guards for the disposable
// role backend. It does not dial, execute SQL, admit peer custody or join a driver.
package catalogwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

var ErrWire = errors.New("protected-role protocol rejected")

const (
	ReceiveBytes = 65536
	SendBytes    = 32768
	BodyBytes    = 8192
	Frames       = 1024
)

type field struct {
	name string
	oid  uint32
}
type shape struct {
	fields                 []field
	description, row, rows int
}

var shapes = [...]shape{
	{[]field{{"read_only", 16}, {"repeatable_read", 16}, {"client_encoding", 16}, {"standard_strings", 16}, {"search_path", 16}, {"timezone", 16}, {"datestyle", 16}, {"statement_timeout", 16}, {"lock_timeout", 16}}, 285, 47, 2},
	{[]field{{"peer", 25}, {"identity_equal", 16}, {"target_equal", 16}, {"version_equal", 16}, {"target_count", 20}}, 152, 42, 2},
	{[]field{{"name", 25}, {"superuser", 16}, {"inherit", 16}, {"create_role", 16}, {"create_database", 16}, {"login", 16}, {"replication", 16}, {"bypass_rls", 16}, {"connection_limit", 23}, {"valid_until_absent", 16}, {"configuration_absent", 16}}, 337, 85, 5},
	{[]field{{"forbidden_membership", 16}}, 41, 7, 1},
	{[]field{{"forbidden_setting", 16}}, 38, 7, 1},
}

// Negative steps are startup (-1), timeout pairs (-2/-3), BEGIN (-4),
// ROLLBACK (-5); nonnegative steps are B00/R00/R01/R02/R03.
var sequence = [...]int{-1, -2, -4, -3, 0, -3, 1, -3, 2, -3, 3, -3, 4, -3, -5}

// Reader forwards a frame only after its complete bounded body and phase are
// validated. Place it between the driver's background reader and protocol
// decoder, with Transport beneath the background reader. One trusted owner must
// serialize Read; there is no caller-selected phase or query reset. Received bytes
// cannot prove sent SQL, source authority, driver cleanup or server exit.
type Reader struct {
	source                                             io.Reader
	buf                                                [5 + BodyBytes]byte
	start, end, step, received, frames, rows, commands int
	description, auth, key                             bool
	failed                                             bool
}

func NewReader(source io.Reader) *Reader { return &Reader{source: source} }

func (r *Reader) Read(dst []byte) (int, error) {
	if r.failed {
		return 0, ErrWire
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if r.start == r.end && r.step == len(sequence) {
		var extra [1]byte
		if r.source != nil {
			n, err := r.source.Read(extra[:])
			if n == 0 && err == io.EOF {
				return 0, io.EOF
			}
		}
		r.failed = true
		return 0, ErrWire
	}
	if r.start == r.end {
		if !r.load() {
			r.failed = true
			return 0, ErrWire
		}
	}
	n := copy(dst, r.buf[r.start:r.end])
	r.start += n
	return n, nil
}

// Complete reports only the validated response sequence and delivered final
// ReadyForQuery. It does not establish stream EOF, process or connection cleanup.
func (r *Reader) Complete() bool { return !r.failed && r.step == len(sequence) && r.start == r.end }

func (r *Reader) fill(dst []byte) bool {
	if r.source == nil || len(dst) > ReceiveBytes-r.received {
		return false
	}
	for len(dst) > 0 {
		n, err := r.source.Read(dst)
		if n < 0 || n > len(dst) {
			return false
		}
		r.received += n
		if err != nil || n == 0 {
			return false
		}
		dst = dst[n:]
	}
	return true
}
func (r *Reader) load() bool {
	if r.step >= len(sequence) || r.frames >= Frames || !r.fill(r.buf[:5]) {
		return false
	}
	length := binary.BigEndian.Uint32(r.buf[1:5])
	if length < 4 || length > 4+BodyBytes {
		return false
	}
	size := int(length) - 4
	kind := r.buf[0]
	phase := sequence[r.step]
	if phase >= 0 {
		s := shapes[phase]
		if kind == 'T' && size > s.description || kind == 'D' && size > s.row {
			return false
		}
	}
	if !r.fill(r.buf[5:5+size]) || !r.accept(kind, r.buf[5:5+size], phase) {
		return false
	}
	r.frames++
	r.start = 0
	r.end = 5 + size
	return true
}
func (r *Reader) accept(kind byte, b []byte, phase int) bool {
	if kind == 'S' {
		// Status values remain bounded private wire data, never artifact authority.
		key, tail, ok := cstring(b)
		if !ok || len(key) == 0 || !utf8.Valid(key) {
			return false
		}
		value, tail, ok := cstring(tail)
		return ok && len(tail) == 0 && utf8.Valid(value) && (phase != -1 || r.auth)
	}
	if phase == -1 {
		switch kind {
		case 'R':
			if r.auth || len(b) != 4 || binary.BigEndian.Uint32(b) != 0 {
				return false
			}
			r.auth = true
			return true
		case 'K':
			if !r.auth || r.key || len(b) != 8 {
				return false
			}
			pid := binary.BigEndian.Uint32(b)
			if pid == 0 || pid > 2147483647 {
				return false
			}
			r.key = true
			return true
		case 'Z':
			if !r.auth || !r.key || len(b) != 1 || b[0] != 'I' {
				return false
			}
			r.next()
			return true
		default:
			return false
		}
	}
	if phase < 0 {
		tag := []byte("SET\x00")
		want := 2
		status := byte('T')
		switch phase {
		case -2:
			status = 'I'
		case -4:
			tag = []byte("BEGIN\x00")
			want = 1
		case -5:
			tag = []byte("ROLLBACK\x00")
			want = 1
			status = 'I'
		}
		if kind == 'C' && r.commands < want && bytes.Equal(b, tag) {
			r.commands++
			return true
		}
		if kind == 'Z' && r.commands == want && len(b) == 1 && b[0] == status {
			r.next()
			return true
		}
		return false
	}
	s := shapes[phase]
	switch kind {
	case 'T':
		if r.description || r.commands != 0 || !description(b, s) {
			return false
		}
		r.description = true
		return true
	case 'D':
		if !r.description || r.commands != 0 || r.rows >= s.rows || !row(b, s, phase) {
			return false
		}
		r.rows++
		return true
	case 'C':
		if !r.description || r.commands != 0 || !bytes.Equal(b, []byte("SELECT "+strconv.Itoa(r.rows)+"\x00")) {
			return false
		}
		r.commands = 1
		return true
	case 'Z':
		if r.commands != 1 || len(b) != 1 || b[0] != 'T' {
			return false
		}
		r.next()
		return true
	default:
		return false
	}
}
func (r *Reader) next() { r.step++; r.rows = 0; r.commands = 0; r.description = false }
func cstring(b []byte) ([]byte, []byte, bool) {
	n := bytes.IndexByte(b, 0)
	if n < 0 {
		return nil, nil, false
	}
	return b[:n], b[n+1:], true
}
func description(b []byte, s shape) bool {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(s.fields) {
		return false
	}
	b = b[2:]
	for _, f := range s.fields {
		name, tail, ok := cstring(b)
		if !ok || !bytes.Equal(name, []byte(f.name)) || len(tail) < 18 {
			return false
		}
		if binary.BigEndian.Uint32(tail[6:10]) != f.oid || binary.BigEndian.Uint16(tail[16:18]) != 0 {
			return false
		}
		b = tail[18:]
	}
	return len(b) == 0
}
func row(b []byte, s shape, phase int) bool {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(s.fields) {
		return false
	}
	b = b[2:]
	for i, f := range s.fields {
		if len(b) < 4 {
			return false
		}
		length := binary.BigEndian.Uint32(b)
		b = b[4:]
		if length == 0xffffffff {
			if f.oid != 25 {
				return false
			}
			continue
		}
		if length > 28 || int(length) > len(b) {
			return false
		}
		v := b[:int(length)]
		b = b[int(length):]
		switch f.oid {
		case 16:
			if !bytes.Equal(v, []byte("t")) && !bytes.Equal(v, []byte("f")) {
				return false
			}
		case 20, 23:
			bits := 64
			if f.oid == 23 {
				bits = 32
			}
			n, err := strconv.ParseInt(string(v), 10, bits)
			if err != nil || strconv.FormatInt(n, 10) != string(v) {
				return false
			}
		case 25:
			if i != 0 {
				return false
			}
			if phase == 1 {
				if !bytes.Equal(v, []byte("aervium_runtime")) && !bytes.Equal(v, []byte("aervium_migrator")) {
					return false
				}
			} else {
				found := false
				for _, name := range []string{"aervium_bookkeeping_executor", "aervium_migrator", "aervium_runtime", "aervium_storage_owner"} {
					if bytes.Equal(v, []byte(name)) {
						found = true
					}
				}
				if !found {
					return false
				}
			}
		default:
			return false
		}
	}
	return len(b) == 0
}
