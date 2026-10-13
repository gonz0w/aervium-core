// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"strconv"
)

// The observer guard is a distinct private stdout protocol. It confirms only
// canonical ready/false/closed/EOF, never SQL, driver, process or OS absence.
type observerArrival struct {
	line                [512]byte
	used, bytes, frames int
	pid                 int64
	failed, eof         bool
}

func (*observerArrival) String() string       { return "[observer arrival redacted]" }
func (o *observerArrival) GoString() string   { return o.String() }
func (o *observerArrival) reject() error      { o.failed = true; return errClient }
func (*observerArrival) CanCommand(byte) bool { return false }
func (o *observerArrival) Commit(byte) error  { return o.reject() }
func (o *observerArrival) Remaining() int     { return 1536 - o.bytes }
func (o *observerArrival) ReadyPID() (int64, error) {
	if o.failed || o.pid <= 0 {
		return 0, errClient
	}
	return o.pid, nil
}
func (o *observerArrival) Observe(b []byte) ([]byte, error) {
	if o.failed || o.eof || len(b) > o.Remaining() {
		return nil, o.reject()
	}
	o.bytes += len(b)
	var out []byte
	for _, v := range b {
		if o.frames == 3 || o.used == len(o.line) {
			return nil, o.reject()
		}
		o.line[o.used] = v
		o.used++
		if v != '\n' {
			continue
		}
		line := o.line[:o.used]
		if catalogbytes.Validate(line, catalogbytes.Limits{Bytes: 512, Depth: 2, Nodes: 8, Container: 2, String: 32}) != nil {
			return nil, o.reject()
		}
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.UseNumber()
		var m map[string]any
		if decoder.Decode(&m) != nil {
			return nil, o.reject()
		}
		switch o.frames {
		case 0:
			n, ok := m["backend_pid"].(json.Number)
			if !ok || len(m) != 2 || m["kind"] != "ready" {
				return nil, o.reject()
			}
			pid, e := strconv.ParseInt(string(n), 10, 32)
			if e != nil || pid <= 0 {
				return nil, o.reject()
			}
			o.pid = pid
		case 1:
			if len(m) != 2 || m["kind"] != "absent" || m["backend_present"] != false {
				return nil, o.reject()
			}
		case 2:
			if len(m) != 1 || m["kind"] != "closed" {
				return nil, o.reject()
			}
		}
		o.frames++
		out = append(out, line...)
		o.used = 0
	}
	return out, nil
}
func (o *observerArrival) EOF() error {
	if o.failed || o.eof || o.used != 0 || o.frames != 3 {
		return o.reject()
	}
	o.eof = true
	return nil
}
func (o *observerArrival) Complete() bool { return !o.failed && o.eof && o.frames == 3 }
