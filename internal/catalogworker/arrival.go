// SPDX-License-Identifier: BSD-3-Clause

package catalogworker

import "github.com/gonz0w/aervium-core/internal/catalogroles"

// Arrival validates pipe observations before accepted delivery. Its zero value
// expects ready. The owning reader and command writer MUST serialize all methods
// with the same state lock, including commit immediately after a successful full
// write. This is local observation order, not remote-write causality or native
// source/fixture authority. Session still performs its own independent checks.
// Keep one held pointer; copying this value is not an ownership transfer.
type Arrival struct {
	line                             [FrameBytes]byte
	used, bytes, frames, query, rows int
	pid                              int64
	phase                            arrivalPhase
	failed, eof                      bool
}
type arrivalPhase uint8

const (
	arrivalReady arrivalPhase = iota
	arrivalIdle
	arrivalColumns
	arrivalRows
	arrivalClosed
	arrivalEOF
)

func (a *Arrival) String() string   { return "[protected-role arrival redacted]" }
func (a *Arrival) GoString() string { return a.String() }
func (a *Arrival) reject() error    { a.failed = true; return catalogroles.ErrObservation }

// CanCommand checks the allowance before starting a write; it never arms a
// reply. A queued end can permit the next command, but Session additionally
// requires consuming/closing the preceding Rows.
func (a *Arrival) CanCommand(c byte) bool {
	if a.failed || a.eof || a.phase != arrivalIdle || a.used != 0 {
		return false
	}
	commands := [...]byte{'0', '1', '2', '3'}
	if a.query >= 0 && a.query < len(commands) {
		return c == commands[a.query]
	}
	return a.query == len(schemas) && c == 'C'
}

// Commit is called only after the actual one-byte write succeeds. A response
// observed during a delayed or unsuccessful write has already failed sticky.
func (a *Arrival) Commit(c byte) error {
	if !a.CanCommand(c) {
		return a.reject()
	}
	if c == 'C' {
		a.phase = arrivalClosed
	} else {
		a.phase = arrivalColumns
		a.rows = 0
	}
	return nil
}

// Observe counts every byte, including partial frames and prefetched data. Only
// complete canonical frames with valid shape/order are returned, detached from
// fixed scratch storage. A failing chunk returns no partial accepted output.
// The owner caps each reader chunk; total returned data cannot exceed OutputBytes.
func (a *Arrival) Observe(data []byte) ([]byte, error) {
	if a.failed || a.eof || len(data) > OutputBytes-a.bytes {
		return nil, a.reject()
	}
	a.bytes += len(data)
	var accepted []byte
	for _, b := range data {
		// Reject the first unarmed/trailing byte, not just its eventual LF. A
		// partial frame cannot cross an idle phase and later be legitimized.
		if a.phase == arrivalIdle || a.phase == arrivalEOF || a.used == FrameBytes || a.frames == FrameCount {
			return nil, a.reject()
		}
		a.line[a.used] = b
		a.used++
		if b != '\n' {
			continue
		}
		f, err := parse(a.line[:a.used], a.query)
		if err != nil {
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
			switch f.kind {
			case "row":
				if a.rows >= schemas[a.query].rows {
					return nil, a.reject()
				}
				a.rows++
			case "end":
				a.query++
				a.phase = arrivalIdle
			default:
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
		a.frames++
		accepted = append(accepted, a.line[:a.used]...)
		a.used = 0
	}
	return accepted, nil
}
func (a *Arrival) EOF() error {
	if a.failed || a.eof || a.phase != arrivalEOF || a.used != 0 {
		return a.reject()
	}
	a.eof = true
	return nil
}
func (a *Arrival) Complete() bool { return !a.failed && a.eof && a.phase == arrivalEOF }

// Remaining includes incomplete observed frames, so the pipe reader uses only a
// one-byte terminal EOF/overflow probe at the exact lifetime byte ceiling.
func (a *Arrival) Remaining() int { return OutputBytes - a.bytes }

// ReadyPID returns detached validated worker metadata, not process/server/native
// authority. The concrete owner must separately bind source, kernel and fixture
// custody; caller-supplied Finish arguments cannot set or replace this record.
// Serialize with Observe under the owner's state lock. Failure suppresses it.
func (a *Arrival) ReadyPID() (int64, error) {
	if a.failed || a.pid <= 0 {
		return 0, catalogroles.ErrObservation
	}
	return a.pid, nil
}
