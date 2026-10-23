// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"encoding/binary"
	"io"
	"strconv"
	"sync"
	"unicode/utf8"
)

// This is a separate transaction response profile. The existing advisory-guard
// framing and its cumulative budgets are unchanged. Every profile is selected
// from compiled statements before sending, never from server fields or IPC SQL.
const transactionBodyBytes = 540672
const transactionResultBytes = 16 * 1024 * 1024
const transactionRows = 4097

type transactionColumn struct {
	name     string
	oid      uint32
	width    int
	nullable bool
}
type transactionProjection struct {
	columns []transactionColumn
	rows    int
	tag     string
	status  byte
}

func (p transactionProjection) valid() bool {
	if p.status != 'I' && p.status != 'T' || p.rows < 0 || p.rows > transactionRows || len(p.columns) > 64 {
		return false
	}
	if len(p.columns) == 0 {
		return p.rows == 0 && (installDDLTag(p.tag) || p.tag == "LOCK TABLE" || p.tag == "BEGIN" || p.tag == "COMMIT" || p.tag == "ROLLBACK" || p.tag == "SET" || p.tag == "INSERT 0 1" || p.tag == "UPDATE 1" || p.tag == "DELETE 1")
	}
	if p.rows < 1 || p.tag != "SELECT" {
		return false
	}
	rowBytes := 2 + 4*len(p.columns)
	for _, c := range p.columns {
		if len(c.name) < 1 || len(c.name) > 63 || !utf8.ValidString(c.name) || bytes.IndexByte([]byte(c.name), 0) >= 0 || c.width < 1 || c.width > transactionBodyBytes-rowBytes {
			return false
		}
		switch c.oid {
		case 16, 17, 20, 21, 23, 25, 1043:
		default:
			return false
		}
		rowBytes += c.width
	}
	return rowBytes <= transactionBodyBytes && int64(rowBytes+5)*int64(p.rows)+16384 <= transactionResultBytes
}

// The reader checks complete bounded frames and nested counts/lengths before
// pgx sees a byte. It retains one row frame, not an entire result or history.
type transactionFrames struct {
	mu                                                                sync.Mutex
	source                                                            io.Reader
	buf                                                               [5 + transactionBodyBytes]byte
	start, end, received, frames, rows, parameters                    int
	profile                                                           transactionProjection
	auth, key, done, query, description, command, serverError, failed bool
}

func (r *transactionFrames) prepare(p transactionProjection) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed || !r.done || r.start != r.end || !p.valid() {
		r.failed = true
		return false
	}
	p.columns = append([]transactionColumn(nil), p.columns...)
	r.profile = p
	r.received, r.frames, r.rows, r.parameters = 0, 0, 0, 0
	r.query, r.done, r.description, r.command, r.serverError = true, false, false, false, false
	return true
}
func (r *transactionFrames) complete() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.failed && r.done && r.start == r.end
}
func (r *transactionFrames) reject() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = true
}
func (r *transactionFrames) Read(out []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed {
		return 0, ErrAdmission
	}
	if len(out) == 0 {
		return 0, nil
	}
	if r.start == r.end {
		if r.done || r.frames >= transactionRows+32 || !r.fill(r.buf[:5]) {
			r.failed = true
			return 0, ErrAdmission
		}
		n := binary.BigEndian.Uint32(r.buf[1:5])
		if n < 4 || n > transactionBodyBytes+4 {
			r.failed = true
			return 0, ErrAdmission
		}
		body := r.buf[5 : 5+int(n)-4]
		if !r.fill(body) || !r.accept(r.buf[0], body) {
			r.failed = true
			return 0, ErrAdmission
		}
		r.start, r.end = 0, 5+len(body)
		r.frames++
	}
	n := copy(out, r.buf[r.start:r.end])
	r.start += n
	return n, nil
}
func (r *transactionFrames) fill(b []byte) bool {
	if r.source == nil || len(b) > transactionResultBytes-r.received {
		return false
	}
	n, e := io.ReadFull(r.source, b)
	r.received += n
	return e == nil
}
func (r *transactionFrames) accept(kind byte, b []byte) bool {
	if kind == 'S' {
		if !r.auth || r.parameters >= 16 || len(b) > 4096 {
			return false
		}
		name, tail, ok := databaseCString(b)
		if !ok || len(name) < 1 || len(name) > 63 || !utf8.Valid(name) {
			return false
		}
		value, tail, ok := databaseCString(tail)
		if !ok || len(tail) != 0 || !utf8.Valid(value) {
			return false
		}
		r.parameters++
		return true
	}
	if !r.query {
		switch kind {
		case 'R':
			if r.auth || len(b) != 4 || binary.BigEndian.Uint32(b) != 0 {
				return false
			}
			r.auth = true
			return true
		case 'K':
			if !r.auth || r.key || len(b) != 8 || binary.BigEndian.Uint32(b) == 0 || binary.BigEndian.Uint32(b) > 2147483647 {
				return false
			}
			r.key = true
			return true
		case 'Z':
			if !r.auth || !r.key || len(b) != 1 || b[0] != 'I' {
				return false
			}
			r.done = true
			return true
		default:
			return false
		}
	}
	if kind == 'E' {
		if r.command || r.serverError || !transactionError(b) {
			return false
		}
		r.serverError = true
		return true
	}
	if kind == 'Z' && r.serverError {
		if len(b) != 1 || b[0] != 'I' && b[0] != 'T' && b[0] != 'E' {
			return false
		}
		r.done = true
		return true
	}
	if r.serverError {
		return false
	}
	switch kind {
	case 'T':
		if r.description || r.command || len(r.profile.columns) == 0 || len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(r.profile.columns) {
			return false
		}
		tail := b[2:]
		for _, c := range r.profile.columns {
			name, next, ok := databaseCString(tail)
			if !ok || string(name) != c.name || len(next) < 18 || binary.BigEndian.Uint32(next[6:10]) != c.oid || binary.BigEndian.Uint16(next[16:18]) != 0 {
				return false
			}
			tail = next[18:]
		}
		if len(tail) != 0 {
			return false
		}
		r.description = true
		return true
	case 'D':
		if !r.description || r.command || r.rows >= r.profile.rows || len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(r.profile.columns) {
			return false
		}
		tail := b[2:]
		for _, c := range r.profile.columns {
			if len(tail) < 4 {
				return false
			}
			n := binary.BigEndian.Uint32(tail)
			tail = tail[4:]
			if n == 0xffffffff {
				if !c.nullable {
					return false
				}
				continue
			}
			if n > transactionBodyBytes {
				return false
			}
			if int(n) > c.width || int(n) > len(tail) {
				return false
			}
			tail = tail[int(n):]
		}
		if len(tail) != 0 {
			return false
		}
		r.rows++
		return true
	case 'C':
		if r.command {
			return false
		}
		want := r.profile.tag
		if len(r.profile.columns) > 0 {
			if !r.description {
				return false
			}
			want += " " + strconv.Itoa(r.rows)
		} else if r.description || r.rows != 0 {
			return false
		}
		// PostgreSQL can positively report an aborted COMMIT as ROLLBACK. The
		// transaction executor still validates this as failure, never success.
		if !bytes.Equal(b, append([]byte(want), 0)) && !(r.profile.tag == "COMMIT" && bytes.Equal(b, []byte("ROLLBACK\x00"))) {
			return false
		}
		r.command = true
		return true
	case 'Z':
		if !r.command || len(b) != 1 || b[0] != r.profile.status {
			return false
		}
		r.done = true
		return true
	default:
		return false
	}
}

func transactionError(b []byte) bool {
	if len(b) < 2 || len(b) > 4096 || b[len(b)-1] != 0 {
		return false
	}
	seen := map[byte]bool{}
	tail := b
	for count := 0; count < 24 && len(tail) > 1; count++ {
		kind := tail[0]
		tail = tail[1:]
		if !bytes.ContainsRune([]byte("SVCMDHPWstcdnFLR"), rune(kind)) || seen[kind] {
			return false
		}
		seen[kind] = true
		value, next, ok := databaseCString(tail)
		if !ok || len(value) > 2048 || !utf8.Valid(value) {
			return false
		}
		tail = next
	}
	return len(tail) == 1 && tail[0] == 0 && seen['S'] && seen['C'] && seen['M']
}

// This is transport shape only. The tracer still admits only compiled schema
// statements (and ordinary fixed statements) before any outgoing query bytes.
func installDDLTag(tag string) bool {
	switch tag {
	case "CREATE SCHEMA", "CREATE TABLE", "CREATE INDEX", "CREATE FUNCTION", "GRANT", "REVOKE", "ALTER DEFAULT PRIVILEGES", "RESET":
		return true
	}
	return false
}
