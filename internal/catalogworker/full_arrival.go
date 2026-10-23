// SPDX-License-Identifier: BSD-3-Clause
package catalogworker

import (
	"bytes"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// FullArrival is the fixed profile2 pre-delivery/command fence. As Arrival, its
// original owner serializes every method; copies are not ownership transfers.
type FullArrival struct {
	line                             []byte
	used, bytes, frames, query, rows int
	pid                              int64
	phase                            arrivalPhase
	failed, eof                      bool
}

func (a *FullArrival) reject() error { a.failed = true; return catalogroles.ErrObservation }
func (a *FullArrival) CanFullCommand(b []byte) bool {
	want, ok := FullCommand(a.query)
	return ok && !a.failed && !a.eof && a.phase == arrivalIdle && a.used == 0 && bytes.Equal(want, b)
}
func (a *FullArrival) CommitFull(b []byte) error {
	if !a.CanFullCommand(b) {
		return a.reject()
	}
	if len(b) == 1 {
		a.phase = arrivalClosed
	} else {
		a.phase = arrivalColumns
		a.rows = 0
	}
	return nil
}
func (a *FullArrival) CanCommand(c byte) bool { return a.CanFullCommand([]byte{c}) }
func (a *FullArrival) Commit(c byte) error    { return a.CommitFull([]byte{c}) }
func (a *FullArrival) Observe(data []byte) ([]byte, error) {
	if a.failed || a.eof || len(data) > FullOutputBytes-a.bytes {
		return nil, a.reject()
	}
	a.bytes += len(data)
	var out []byte
	if a.line == nil {
		a.line = make([]byte, FullFrameBytes)
	}
	for _, b := range data {
		if a.phase == arrivalIdle || a.phase == arrivalEOF || a.used == FullFrameBytes || a.frames == FullFrameCount {
			return nil, a.reject()
		}
		a.line[a.used] = b
		a.used++
		if b != '\n' {
			continue
		}
		f, e := parseFull(a.line[:a.used], a.query)
		if e != nil {
			return nil, a.reject()
		}
		switch a.phase {
		case arrivalReady:
			if f.kind != "ready" {
				return nil, a.reject()
			}
			a.pid = f.pid
			a.phase = arrivalIdle
		case arrivalColumns:
			if f.kind != "columns" {
				return nil, a.reject()
			}
			a.phase = arrivalRows
		case arrivalRows:
			if f.kind == "end" {
				a.query++
				a.phase = arrivalIdle
			} else if f.kind == "row" {
				q, ok := fullQuery(a.query)
				if !ok || a.rows >= q {
					return nil, a.reject()
				}
				a.rows++
			} else {
				return nil, a.reject()
			}
		case arrivalClosed:
			if f.kind != "closed" {
				return nil, a.reject()
			}
			a.phase = arrivalEOF
		default:
			return nil, a.reject()
		}
		out = append(out, a.line[:a.used]...)
		a.used = 0
		a.frames++
	}
	return out, nil
}
func fullQuery(index int) (int, bool) {
	s := &state{full: true}
	n := s.queryRows(index)
	return n, n > 0
}
func (a *FullArrival) EOF() error {
	if a.failed || a.eof || a.phase != arrivalEOF || a.used != 0 {
		return a.reject()
	}
	a.eof = true
	return nil
}
func (a *FullArrival) Complete() bool { return !a.failed && a.eof && a.phase == arrivalEOF }
func (a *FullArrival) Remaining() int { return FullOutputBytes - a.bytes }
func (a *FullArrival) ReadyPID() (int64, error) {
	if a.failed || a.pid <= 0 {
		return 0, catalogroles.ErrObservation
	}
	return a.pid, nil
}
