// SPDX-License-Identifier: BSD-3-Clause
package catalogworker

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func arrivalEncodeTest(v map[string]any) []byte {
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(v)
	return b.Bytes()
}
func arrivalReadyTest() []byte { return []byte("{\"backend_pid\":4321,\"kind\":\"ready\"}\n") }
func arrivalReplyTest(q int) []byte {
	names := [][]string{{"peer", "identity_equal", "target_equal", "version_equal", "target_count"}, {"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent"}, {"forbidden_membership"}, {"forbidden_setting"}}
	return append(arrivalEncodeTest(map[string]any{"columns": names[q], "kind": "columns"}), []byte("{\"kind\":\"end\"}\n")...)
}
func TestArrivalFragmentedNormal(t *testing.T) {
	a := &Arrival{}
	feed := func(b []byte) {
		t.Helper()
		var got []byte
		for _, c := range b {
			out, e := a.Observe([]byte{c})
			if e != nil {
				t.Fatal(e)
			}
			got = append(got, out...)
		}
		if !bytes.Equal(got, b) {
			t.Fatal("fragmented bytes changed")
		}
	}
	feed(arrivalReadyTest())
	for q, c := range []byte("0123") {
		if !a.CanCommand(c) || a.Commit(c) != nil {
			t.Fatal("command rejected")
		}
		feed(arrivalReplyTest(q))
	}
	if a.Commit('C') != nil {
		t.Fatal("C")
	}
	feed([]byte("{\"kind\":\"closed\"}\n"))
	if a.EOF() != nil || !a.Complete() || a.CanCommand('C') {
		t.Fatal("completion")
	}
	if _, e := a.Observe([]byte("x")); e == nil || a.Complete() {
		t.Fatal("trailing byte revived")
	}
}
func TestArrivalRejectsOrderAndGrammar(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prefix  []byte
		command byte
		bad     []byte
	}{
		{"ready-trailing-partial", nil, 0, append(arrivalReadyTest(), '{')},
		{"unarmed-columns", arrivalReadyTest(), 0, arrivalReplyTest(0)},
		{"duplicate-ready", arrivalReadyTest(), 0, arrivalReadyTest()},
		{"early-closed", arrivalReadyTest(), '0', []byte("{\"kind\":\"closed\"}\n")},
		{"wrong-columns", arrivalReadyTest(), '0', arrivalReplyTest(1)},
		{"row-before-columns", arrivalReadyTest(), '0', []byte("{\"cells\":[null,true,true,true,1],\"kind\":\"row\"}\n")},
		{"duplicate-keys", nil, 0, []byte("{\"backend_pid\":4321,\"kind\":\"ready\",\"kind\":\"ready\"}\n")},
		{"noncanonical", nil, 0, []byte("{\"kind\":\"ready\",\"backend_pid\":4321}\n")},
		{"bad-pid", nil, 0, []byte("{\"backend_pid\":0,\"kind\":\"ready\"}\n")},
		{"private-error", nil, 0, []byte("{\"code\":\"observation\",\"kind\":\"error\"}\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Arrival{}
			if len(tc.prefix) > 0 {
				if _, e := a.Observe(tc.prefix); e != nil {
					t.Fatal(e)
				}
			}
			if tc.command != 0 && a.Commit(tc.command) != nil {
				t.Fatal("setup")
			}
			if out, e := a.Observe(tc.bad); e == nil || out != nil {
				t.Fatal("invalid chunk admitted")
			}
			if a.Commit('0') == nil || a.EOF() == nil || a.Complete() {
				t.Fatal("failure revived")
			}
		})
	}
}
func TestArrivalRowsAndPartialBoundaries(t *testing.T) {
	a := &Arrival{}
	_, _ = a.Observe(arrivalReadyTest())
	_ = a.Commit('0')
	reply := arrivalReplyTest(0)
	columns := reply[:bytes.IndexByte(reply, '\n')+1]
	_, _ = a.Observe(columns)
	row := []byte("{\"cells\":[null,true,true,true,1],\"kind\":\"row\"}\n")
	for i := 0; i < 2; i++ {
		if _, e := a.Observe(row); e != nil {
			t.Fatal("inclusive row bound")
		}
	}
	if out, e := a.Observe(row); e == nil || out != nil {
		t.Fatal("row overflow")
	}
	b := &Arrival{}
	_, _ = b.Observe(arrivalReadyTest())
	_ = b.Commit('0')
	if _, e := b.Observe(append(arrivalReplyTest(0), '{')); e == nil {
		t.Fatal("prefetched next partial")
	}
	if b.Commit('1') == nil {
		t.Fatal("later command legitimized prefetch")
	}
	c := &Arrival{}
	_, _ = c.Observe(arrivalReadyTest())
	_ = c.Commit('0')
	if out, e := c.Observe([]byte("{")); e != nil || len(out) != 0 {
		t.Fatal("partial published")
	}
	if c.EOF() == nil {
		t.Fatal("partial EOF")
	}
}
func TestArrivalBudgetsAndRedaction(t *testing.T) {
	// The exact semantic stream is smaller than these ceilings. Test budget
	// arithmetic at trusted internal boundary states, not fictitious valid frames.
	a := &Arrival{bytes: OutputBytes - 1}
	if out, e := a.Observe([]byte("{")); e != nil || len(out) != 0 || a.bytes != OutputBytes {
		t.Fatal("byte boundary")
	}
	if _, e := a.Observe([]byte("x")); e == nil {
		t.Fatal("lifetime overflow")
	}
	b := &Arrival{frames: FrameCount - 1}
	if _, e := b.Observe(arrivalReadyTest()); e != nil || b.frames != FrameCount {
		t.Fatal("frame boundary")
	}
	if _, e := b.Observe([]byte("x")); e == nil {
		t.Fatal("frame overflow")
	}
	c := &Arrival{}
	if _, e := c.Observe(bytes.Repeat([]byte{'x'}, FrameBytes)); e != nil || c.used != FrameBytes {
		t.Fatal("frame scratch boundary")
	}
	if _, e := c.Observe([]byte("x")); e == nil {
		t.Fatal("frame byte overflow")
	}
	d := &Arrival{}
	_, _ = d.Observe([]byte("private-output-canary"))
	if strings.Contains(d.String(), "canary") || strings.Contains(d.GoString(), "canary") {
		t.Fatal("diagnostic leak")
	}
	for phase := arrivalReady; phase <= arrivalClosed; phase++ {
		x := &Arrival{phase: phase}
		if x.EOF() == nil {
			t.Fatal("early EOF")
		}
	}
}

func TestArrivalReadyMetadataCannotSurviveFailure(t *testing.T) {
	a := &Arrival{}
	if pid, e := a.ReadyPID(); pid != 0 || e == nil {
		t.Fatal("metadata before validated ready")
	}
	if _, e := a.Observe([]byte("{\"backend_pid\":4321,\"kind\":\"ready\"}\n")); e != nil {
		t.Fatal(e)
	}
	if pid, e := a.ReadyPID(); pid != 4321 || e != nil {
		t.Fatal("missing detached ready metadata")
	}
	if _, e := a.Observe([]byte("{")); e == nil {
		t.Fatal("unarmed byte")
	}
	if pid, e := a.ReadyPID(); pid != 0 || e == nil {
		t.Fatal("failed observation retained usable metadata")
	}
}
