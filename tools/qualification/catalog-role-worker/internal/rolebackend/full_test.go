// SPDX-License-Identifier: BSD-3-Clause
package rolebackend

import (
	"bytes"
	"context"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"io"
	"strings"
	"testing"
)

func TestFullQualificationPureConvertAndOutput(t *testing.T) {
	q, _ := catalogscope.FullQuerySpec(12, false)
	raw := make([][]byte, len(q.Columns))
	for i, c := range q.Columns {
		v := "public"
		if c.OID == 16 {
			v = "f"
		}
		if c.OID == 20 {
			v = "-1"
		}
		raw[i] = []byte(v)
	}
	if _, e := fullConvert(raw, q); e != nil {
		t.Fatal(e)
	}
	for i, c := range q.Columns {
		if c.OID == 20 {
			raw[i] = []byte("01")
			break
		}
	}
	if _, e := fullConvert(raw, q); e == nil {
		t.Fatal("noncanonical int")
	}
	var out bytes.Buffer
	o := fullOutput{w: &out}
	if o.emit(map[string]any{"kind": "ready", "backend_pid": int64(4321), "profile": int64(2)}) != nil || !strings.Contains(out.String(), "\"profile\":2") {
		t.Fatal("fixedready")
	}
	o.bytes = 16 * 1024 * 1024
	if o.emit(map[string]any{"kind": "end"}) == nil || !o.failed {
		t.Fatal("lifetime cap")
	}
	o = fullOutput{w: fullPureShortWriter{}}
	if o.emit(map[string]any{"kind": "end"}) == nil || !o.failed {
		t.Fatal("short output")
	}
}

type fullPureShortWriter struct{}

func (fullPureShortWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
func TestFullQualificationPureRefusesBeforeDriver(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if RunFull(ctx, "foreign", strings.NewReader(""), io.Discard) == nil {
		t.Fatal("canceled foreign peer before Parse/Connect")
	}
}
