// SPDX-License-Identifier: BSD-3-Clause
package catalogworker

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
)

const FullFrameBytes = 128 * 1024
const FullOutputBytes = 16 * 1024 * 1024
const FullFrameCount = 32768
const FullQueries = 36

var fullFrameLimits = catalogbytes.Limits{Bytes: FullFrameBytes, Depth: 3, Nodes: 256, Container: 64, String: 32768}

// NewFull selects ONLY the compiled full qualification profile2; it has no
// caller SQL/limits/target/proof override. Original Owner obligations are the
// same as New. It never accepts a legacy ready marker as a full worker.
func NewFull(ctx context.Context, owner Owner) (*Session, error) {
	return newProfileSession(ctx, owner, true)
}
func (s *state) queryCount() int {
	if s.full {
		return FullQueries
	}
	return len(schemas)
}
func (s *state) queryText() (string, bool) {
	if s.full {
		q, ok := catalogscope.FullQuerySpec(s.query, false)
		return q.SQL, ok
	}
	return catalogroles.QueryText(s.query)
}
func (s *state) queryNames(index int) []string {
	if s.full {
		q, ok := catalogscope.FullQuerySpec(index, false)
		if !ok {
			return nil
		}
		out := make([]string, len(q.Columns))
		for i, c := range q.Columns {
			out[i] = c.Name
		}
		return out
	}
	if index < 0 || index >= len(schemas) {
		return nil
	}
	return schemas[index].names
}
func (s *state) queryRows(index int) int {
	if s.full {
		q, ok := catalogscope.FullQuerySpec(index, false)
		if !ok {
			return 0
		}
		return q.MaxRows
	}
	if index < 0 || index >= len(schemas) {
		return 0
	}
	return schemas[index].rows
}
func (s *state) nextCommand() bool {
	if !s.full {
		if s.query < 0 || s.query >= len(schemas) {
			s.fail(catalogroles.ErrQuery)
			return false
		}
		return s.command("0123"[s.query])
	}
	if len(s.fullInput.pending) != 0 {
		s.fail(catalogroles.ErrQuery)
		return false
	}
	b, ok := FullCommand(s.query)
	if !ok || !s.live() {
		s.fail(catalogroles.ErrQuery)
		return false
	}
	n, e := s.owner.Write(s.ctx, b)
	if n != len(b) || e != nil {
		s.fail(catalogroles.ErrQuery)
	}
	return s.live()
}
func (s *state) eof() bool {
	if s.full {
		return s.fullInput.eof(s.ctx, s.owner)
	}
	return s.input.eof(s.ctx, s.owner)
}

// FullCommand returns one immutable profile2 command. Q has one binary uint8
// index; close remains a separate C. There is no ASCII-index/C collision.
func FullCommand(index int) ([]byte, bool) {
	if index < 0 || index > FullQueries {
		return nil, false
	}
	if index == FullQueries {
		return []byte{'C'}, true
	}
	return []byte{'Q', byte(index)}, true
}
func FullCommandLabel(index int) (string, bool) {
	b, ok := FullCommand(index)
	if !ok {
		return "", false
	}
	return hex.EncodeToString(b), true
}

func fullCells(cells []any, q catalogscope.QuerySpec, columns bool) ([]any, bool) {
	if len(cells) != len(q.Columns) {
		return nil, false
	}
	out := make([]any, len(cells))
	for i, v := range cells {
		c := q.Columns[i]
		if columns {
			if v != c.Name {
				return nil, false
			}
			out[i] = v
			continue
		}
		if v == nil {
			if !c.Nullable {
				return nil, false
			}
			continue
		}
		switch c.OID {
		case 25:
			s, ok := v.(string)
			if !ok || len(s) > c.MaxBytes {
				return nil, false
			}
			for _, b := range []byte(s) {
				if b < 32 || b > 126 {
					return nil, false
				}
			}
			if strings.HasSuffix(c.Name, "_hex") {
				if len(s)%2 != 0 {
					return nil, false
				}
				for _, b := range []byte(s) {
					if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
						return nil, false
					}
				}
			}
			out[i] = s
		case 16:
			if _, ok := v.(bool); !ok {
				return nil, false
			}
			out[i] = v
		case 20:
			n, ok := v.(json.Number)
			if !ok {
				return nil, false
			}
			value, e := strconv.ParseInt(string(n), 10, 64)
			if e != nil || strconv.FormatInt(value, 10) != string(n) {
				return nil, false
			}
			out[i] = value
		default:
			return nil, false
		}
	}
	return out, true
}
func parseFull(data []byte, index int) (frame, error) {
	if catalogbytes.Validate(data, fullFrameLimits) != nil {
		return frame{}, catalogroles.ErrObservation
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var obj map[string]any
	if d.Decode(&obj) != nil {
		return frame{}, catalogroles.ErrObservation
	}
	kind, _ := obj["kind"].(string)
	f := frame{kind: kind}
	switch kind {
	case "ready":
		n, ok := obj["backend_pid"].(json.Number)
		profile, pok := obj["profile"].(json.Number)
		pid, e := strconv.ParseInt(string(n), 10, 32)
		if len(obj) != 3 || !ok || !pok || profile != "2" || e != nil || pid <= 0 {
			return frame{}, catalogroles.ErrObservation
		}
		f.pid = pid
	case "columns", "row":
		q, ok := catalogscope.FullQuerySpec(index, false)
		if !ok || len(obj) != 2 {
			return frame{}, catalogroles.ErrObservation
		}
		k := "cells"
		if kind == "columns" {
			k = "columns"
		}
		cells, ok := obj[k].([]any)
		if !ok {
			return frame{}, catalogroles.ErrObservation
		}
		var valid bool
		f.cells, valid = fullCells(cells, q, kind == "columns")
		if !valid {
			return frame{}, catalogroles.ErrObservation
		}
	case "end", "closed":
		if len(obj) != 1 {
			return frame{}, catalogroles.ErrObservation
		}
	case "error":
		code, _ := obj["code"].(string)
		if len(obj) != 2 || code != "query" && code != "cleanup" && code != "observation" {
			return frame{}, catalogroles.ErrObservation
		}
		f.code = code
	default:
		return frame{}, catalogroles.ErrObservation
	}
	return f, nil
}

type fullInput struct {
	bytes, frames int
	buf, pending  []byte
	scratch       [4096]byte
}

func (r *fullInput) line(ctx context.Context, owner Owner) ([]byte, error) {
	if r.frames >= FullFrameCount {
		return nil, catalogroles.ErrObservation
	}
	if r.buf == nil {
		r.buf = make([]byte, FullFrameBytes)
	}
	used := 0
	for {
		if ctx.Err() != nil {
			return nil, catalogroles.ErrQuery
		}
		if len(r.pending) == 0 {
			remaining := FullOutputBytes - r.bytes
			if remaining <= 0 {
				return nil, catalogroles.ErrObservation
			}
			n, e := owner.Read(ctx, r.scratch[:min(len(r.scratch), remaining)])
			if n < 1 || n > min(len(r.scratch), remaining) || e != nil || ctx.Err() != nil {
				return nil, catalogroles.ErrQuery
			}
			r.bytes += n
			r.pending = r.scratch[:n]
		}
		n := len(r.pending)
		lf := bytes.IndexByte(r.pending, '\n')
		if lf >= 0 {
			n = lf + 1
		}
		if n > FullFrameBytes-used {
			return nil, catalogroles.ErrObservation
		}
		copy(r.buf[used:], r.pending[:n])
		used += n
		r.pending = r.pending[n:]
		if lf >= 0 {
			r.frames++
			return r.buf[:used], nil
		}
	}
}
func (r *fullInput) eof(ctx context.Context, owner Owner) bool {
	if len(r.pending) != 0 {
		return false
	}
	var b [1]byte
	n, e := owner.Read(ctx, b[:])
	return ctx.Err() == nil && n == 0 && e == io.EOF
}
