// SPDX-License-Identifier: BSD-3-Clause

// Package catalogworker implements the isolated parent protocol adapter for the
// disposable role fixture. It does not launch a worker, prepare a transaction,
// authenticate a peer or prove process/server/observer cleanup.
package catalogworker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strconv"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

const (
	FrameBytes  = 4096
	OutputBytes = 16384
	FrameCount  = 32
)

var frameLimits = catalogbytes.Limits{Bytes: FrameBytes, Depth: 3, Nodes: 64, Container: 11, String: 28}

type schema struct {
	names []string
	types string
	rows  int
}

var schemas = [...]schema{
	{[]string{"peer", "identity_equal", "target_equal", "version_equal", "target_count"}, "sbbbi", 2},
	{[]string{"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent"}, "sbbbbbbbibb", 5},
	{[]string{"forbidden_membership"}, "b", 1},
	{[]string{"forbidden_setting"}, "b", 1},
}

type frame struct {
	kind  string
	pid   int64
	cells []any
	code  string
}

// Parse only after the finite byte grammar validates canonical key ordering,
// duplicates, integer spelling, ASCII strings and structural limits. The JSON
// decoder then operates on at most 4,096 already validated bytes.
func parse(data []byte, query int) (frame, error) {
	if catalogbytes.Validate(data, frameLimits) != nil {
		return frame{}, catalogroles.ErrObservation
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var obj map[string]any
	if d.Decode(&obj) != nil || obj == nil {
		return frame{}, catalogroles.ErrObservation
	}
	kind, ok := obj["kind"].(string)
	if !ok {
		return frame{}, catalogroles.ErrObservation
	}
	f := frame{kind: kind}
	switch kind {
	case "ready":
		if len(obj) != 2 {
			return frame{}, catalogroles.ErrObservation
		}
		n, ok := obj["backend_pid"].(json.Number)
		if !ok {
			return frame{}, catalogroles.ErrObservation
		}
		pid, err := strconv.ParseInt(string(n), 10, 32)
		if err != nil || pid <= 0 {
			return frame{}, catalogroles.ErrObservation
		}
		f.pid = pid
	case "columns", "row":
		if len(obj) != 2 || query < 0 || query >= len(schemas) {
			return frame{}, catalogroles.ErrObservation
		}
		key := "columns"
		if kind == "row" {
			key = "cells"
		}
		cells, ok := obj[key].([]any)
		shape := schemas[query]
		if !ok || len(cells) != len(shape.names) {
			return frame{}, catalogroles.ErrObservation
		}
		for i, value := range cells {
			if kind == "columns" {
				if value != shape.names[i] {
					return frame{}, catalogroles.ErrObservation
				}
				continue
			}
			switch shape.types[i] {
			case 's':
				if value != nil {
					text, ok := value.(string)
					if !ok || !knownName(text) {
						return frame{}, catalogroles.ErrObservation
					}
				}
			case 'b':
				if _, ok := value.(bool); !ok {
					return frame{}, catalogroles.ErrObservation
				}
			case 'i':
				n, ok := value.(json.Number)
				if !ok {
					return frame{}, catalogroles.ErrObservation
				}
				bits := 64
				if query == 1 {
					bits = 32
				}
				integer, err := strconv.ParseInt(string(n), 10, bits)
				if err != nil {
					return frame{}, catalogroles.ErrObservation
				}
				cells[i] = integer
			}
		}
		f.cells = cells
	case "error":
		if len(obj) != 2 {
			return frame{}, catalogroles.ErrObservation
		}
		code, ok := obj["code"].(string)
		if !ok || (code != "observation" && code != "query" && code != "cleanup") {
			return frame{}, catalogroles.ErrObservation
		}
		f.code = code
	case "end", "closed":
		if len(obj) != 1 {
			return frame{}, catalogroles.ErrObservation
		}
	default:
		return frame{}, catalogroles.ErrObservation
	}
	return f, nil
}

func knownName(s string) bool {
	return s == "aervium_bookkeeping_executor" || s == "aervium_migrator" || s == "aervium_runtime" || s == "aervium_storage_owner"
}

type input struct{ bytes, frames int }

// One-byte reads avoid accepting prefetched/trailing output beyond the lifetime
// budget. The trusted owner must separately bound the real pipe/background I/O.
func (r *input) line(ctx context.Context, owner Owner) ([]byte, error) {
	if r.frames >= FrameCount {
		return nil, catalogroles.ErrObservation
	}
	var buf [FrameBytes]byte
	for i := range buf {
		if ctx.Err() != nil || r.bytes >= OutputBytes {
			return nil, catalogroles.ErrQuery
		}
		n, err := owner.Read(ctx, buf[i:i+1])
		if n != 1 || err != nil {
			return nil, catalogroles.ErrQuery
		}
		r.bytes++
		if ctx.Err() != nil {
			return nil, catalogroles.ErrQuery
		}
		if buf[i] == '\n' {
			r.frames++
			return append([]byte(nil), buf[:i+1]...), nil
		}
	}
	return nil, catalogroles.ErrObservation
}

func (r *input) eof(ctx context.Context, owner Owner) bool {
	var extra [1]byte
	n, err := owner.Read(ctx, extra[:])
	return ctx.Err() == nil && n == 0 && err == io.EOF
}
