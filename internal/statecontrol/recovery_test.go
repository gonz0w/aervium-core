// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"
)

// Project the public backup vector into the existing fake session. No SQL,
// native catalog or product backup reader participates in this test.
func TestRecoveryRestartCompatibility(t *testing.T) {
	raw, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/backup-manifest-vectors-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Body string `json:"body_hex"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	body, err := hex.DecodeString(vector.Body)
	if err != nil || len(body) != 218 {
		t.Fatal("invalid backup vector body")
	}

	// All versions currently equal one. Check the order by name as well.
	contracts := [...]string{"schema", "source_inventory", "catalog", "config", "key_file",
		"envelope", "payload", "policy", "binding", "reservation", "time", "audit", "certificate", "cursor"}
	row := make([][]byte, 16)
	row[0] = []byte("1")
	for i, name := range contracts {
		if qManifest.columns[i+1].name != name+"_contract" {
			t.Fatal("installation projection changed", name)
		}
		version := binary.BigEndian.Uint16(body[74+2*i:])
		row[i+1] = []byte(strconv.Itoa(int(version)))
	}
	row[15] = byteaText(body[102:134])

	check := func(t *testing.T, rows [][][]byte, compatible bool) {
		t.Helper()
		c, f, _ := pureFixture(t, false)
		f.rows[qManifest.sql] = rows
		state, out, err := c.LoadRestartControl()
		if !slices.Contains(f.calls, qManifest.sql) {
			t.Fatal("missing installation check")
		}
		if compatible {
			if err != nil || out.Commit != Committed || state.ActiveKey != f.key || state.Binding != f.binding {
				t.Fatal("exact v1 metadata refused")
			}
			return
		}
		if err != ErrRejected || out.Commit != RolledBack || state != (RestartControl{}) ||
			slices.Contains(f.calls, qAccount.sql) || slices.Contains(f.calls, "COMMIT") {
			t.Fatal("incompatible installation reached account state or escaped rollback")
		}
		checkWriterManifestRefusal(t, row, rows)
	}

	check(t, [][][]byte{row}, true)
	check(t, nil, false)
	check(t, [][][]byte{row, row}, false)
	for i, name := range contracts {
		t.Run(name, func(t *testing.T) {
			for _, version := range []string{"0", "2"} {
				changed := slices.Clone(row)
				changed[i+1] = []byte(version)
				check(t, [][][]byte{changed}, false)
			}
		})
	}
	for _, singleton := range []string{"0", "2"} {
		changed := slices.Clone(row)
		changed[0] = []byte(singleton)
		check(t, [][][]byte{changed}, false)
	}
	body[102] ^= 1
	changed := slices.Clone(row)
	changed[15] = byteaText(body[102:134])
	check(t, [][][]byte{changed}, false)
}

// Discovery and hydration are separate transactions on the same writer
// session. A valid binding cannot stand in for the next installation read.
func checkWriterManifestRefusal(t *testing.T, valid [][]byte, invalid [][][]byte) {
	t.Helper()
	checkRollback := func(stage string, f *fakeSession, out Outcome, err error) {
		t.Helper()
		anchor := slices.Index(f.calls, qAnchor.sql)
		manifest := slices.Index(f.calls, qManifest.sql)
		if err != ErrRejected || out.Commit != RolledBack || f.state != 'I' ||
			anchor < 0 || manifest <= anchor || slices.Contains(f.calls, qAccount.sql) ||
			slices.Contains(f.calls, "COMMIT") || f.calls[len(f.calls)-1] != "ROLLBACK" {
			t.Fatalf("%s did not reject the installation after the anchor and before account access", stage)
		}
	}

	c, f, _ := pureFixture(t, false)
	f.rows[qManifest.sql] = invalid
	binding, out, err := discoverWriterBinding(c.ctx, f, f.binding.Account)
	checkRollback("discovery", f, out, err)
	if binding != (Binding{}) {
		t.Fatal("rejected discovery returned a binding")
	}

	c, f, _ = pureFixture(t, false)
	f.rows[qManifest.sql] = [][][]byte{valid}
	binding, out, err = discoverWriterBinding(c.ctx, f, f.binding.Account)
	if err != nil || out.Commit != Committed || binding != f.binding || !slices.Contains(f.calls, qManifest.sql) {
		t.Fatal("valid writer discovery failed")
	}
	f.calls = nil
	f.rows[qManifest.sql] = invalid
	// A downstream error must not mask a skipped manifest check.
	f.errors[qAccount.sql] = ErrRejected
	writer := newControl(c.ctx, f, binding, false)
	state, out, err := writer.LoadState()
	checkRollback("hydration", f, out, err)
	if !reflect.DeepEqual(state, HydratedState{}) {
		t.Fatal("rejected hydration returned partial state")
	}
}
