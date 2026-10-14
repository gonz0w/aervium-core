// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func identitiesTest() [3]bridgeIdentity {
	return [3]bridgeIdentity{{pid: 9001, groups: []uint32{0}}, {pid: 9002, uid: 1001, euid: 1001, gid: 1001, egid: 1001, groups: []uint32{1001, 1003, 1004}}, {pid: 9003, uid: 1002, euid: 1002, gid: 1002, egid: 1002, groups: []uint32{1002, 1003, 1004}}}
}
func bridgeTest(t *testing.T) *bridgeMachine {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	ids := identitiesTest()
	m, e := newHostBridge(ctx, bridgeBinding{fixture: strings.Repeat("a", 32), attempt: strings.Repeat("b", 32), peer: "runtime", target: strings.Repeat("c", 64)}, [2]bridgeIdentity{ids[0], ids[1]})
	if e != nil {
		t.Fatal(e)
	}
	return m
}

// Independent JSON encoder, not catalogbytes.Encode or machine.message.
func packetTest(t *testing.T, m *bridgeMachine, dir bridgeDirection, kind string, extra map[string]any) []byte {
	t.Helper()
	v := map[string]any{"kind": kind, "seq": m.counts[dir], "fixture_id": m.binding.fixture, "attempt_id": m.binding.attempt, "peer": m.binding.peer}
	for k, x := range extra {
		v[k] = x
	}
	var b bytes.Buffer
	if json.NewEncoder(&b).Encode(v) != nil {
		t.Fatal("encoder")
	}
	return b.Bytes()
}
func feedTest(t *testing.T, m *bridgeMachine, dir bridgeDirection, kind string, extra map[string]any) {
	t.Helper()
	if e := m.accept(dir, packetTest(t, m, dir, kind, extra), m.identities[dir]); e != nil {
		t.Fatal("independent phase", e)
	}
}
func admitTest(t *testing.T, m *bridgeMachine) {
	feedTest(t, m, bridgeRoot, "admit", map[string]any{"deadline_unix_ns": m.deadline.UnixNano(), "target_sha256": m.binding.target})
}
func openedTest(t *testing.T, m *bridgeMachine) {
	admitTest(t, m)
	feedTest(t, m, bridgeOwner, "opened", map[string]any{"backend_pid": 4321})
}
func joinedTest(t *testing.T, m *bridgeMachine) {
	openedTest(t, m)
	for _, c := range "0123C" {
		feedTest(t, m, bridgeOwner, "permit", map[string]any{"command": string(c), "deadline_unix_ns": m.deadline.UnixNano()})
		feedTest(t, m, bridgeRoot, "permitted", map[string]any{"command": string(c), "deadline_unix_ns": m.deadline.UnixNano()})
	}
	feedTest(t, m, bridgeOwner, "joined", map[string]any{"backend_pid": 4321, "deadline_unix_ns": m.deadline.UnixNano()})
}
func TestBridgeIndependentSuccessAndMonotonicBudget(t *testing.T) {
	m := bridgeTest(t)
	openedTest(t, m)
	old := m.deadline
	short := old.Add(-time.Second)
	for i, c := range "0123C" {
		d := short
		if i > 0 {
			d = m.deadline
		}
		feedTest(t, m, bridgeOwner, "permit", map[string]any{"command": string(c), "deadline_unix_ns": d.UnixNano()})
		feedTest(t, m, bridgeRoot, "permitted", map[string]any{"command": string(c), "deadline_unix_ns": m.deadline.UnixNano()})
		if m.deadline.After(short) || !m.deadline.Before(old) {
			t.Fatal("deadline renewed")
		}
	}
	feedTest(t, m, bridgeOwner, "joined", map[string]any{"backend_pid": 4321, "deadline_unix_ns": m.deadline.UnixNano()})
	if m.closeHalf(bridgeOwner) != nil {
		t.Fatal("owner EOF")
	}
	feedTest(t, m, bridgeRoot, "observed", map[string]any{"backend_pid": 4321})
	if m.closeHalf(bridgeRoot) != nil || !m.complete() || m.counts != [2]int{7, 7} {
		t.Fatal("missing full route completion")
	}
	if m.closeHalf(bridgeRoot) != errClient || m.complete() {
		t.Fatal("duplicate shutdown revived route")
	}
}

func TestBridgeEffectiveRetainsCallerBeforeSerialization(t *testing.T) {
	m := bridgeTest(t)
	openedTest(t, m)
	ctx, cancel := context.WithTimeout(m.ctx, time.Second)
	defer cancel()
	d, _ := ctx.Deadline()
	work, stop, e := m.effective(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	got, _ := work.Deadline()
	if !m.deadline.Equal(d) || !got.Equal(d) {
		t.Fatal("caller monotonic deadline not retained before serialization")
	}
	feedTest(t, m, bridgeOwner, "permit", map[string]any{"command": "0", "deadline_unix_ns": d.UnixNano()})
	feedTest(t, m, bridgeRoot, "permitted", map[string]any{"command": "0", "deadline_unix_ns": d.UnixNano()})
	if !m.deadline.Equal(d) {
		t.Fatal("serialized permit weakened caller monotonic deadline")
	}
	work, stop2, e := m.effective(m.ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer stop2()
	got, _ = work.Deadline()
	if !got.Equal(d) {
		t.Fatal("later context renewed retained deadline")
	}
}
func TestBridgeRejectsForeignPhaseAndAuthority(t *testing.T) {
	for _, mode := range []string{"fixture", "attempt", "peer", "target", "sequence", "credential-pid", "credential-uid", "credential-groups", "credential-primary", "missing", "extra", "duplicate-key", "whitespace", "empty", "overflow", "negative-pid", "large-pid", "wrong-direction", "failed-code", "prefetch", "deadline-renew", "deadline-expired", "unknown-command", "early-observed", "missing-owner-eof", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			m := bridgeTest(t)
			dir := bridgeRoot
			kind := "admit"
			x := map[string]any{"deadline_unix_ns": m.deadline.UnixNano(), "target_sha256": m.binding.target}
			id := m.identities[dir]
			switch mode {
			case "fixture":
				x["fixture_id"] = strings.Repeat("d", 32)
			case "attempt":
				x["attempt_id"] = strings.Repeat("d", 32)
			case "peer":
				x["peer"] = "migrator"
			case "target":
				x["target_sha256"] = strings.Repeat("d", 64)
			case "sequence":
				x["seq"] = 1
			case "credential-pid":
				id.pid++
			case "credential-uid":
				id.uid = 1
				id.euid = 1
			case "credential-groups":
				id.groups = []uint32{0, 1}
			case "credential-primary":
				id.groups = []uint32{1}
			case "missing":
				delete(x, "target_sha256")
			case "extra":
				x["untrusted"] = false
			case "negative-pid", "large-pid":
				admitTest(t, m)
				dir = bridgeOwner
				id = m.identities[dir]
				kind = "opened"
				pid := int64(-1)
				if mode == "large-pid" {
					pid = 2147483648
				}
				x = map[string]any{"backend_pid": pid}
			case "wrong-direction":
				dir = bridgeOwner
				id = m.identities[dir]
			case "failed-code":
				kind = "failed"
				x = map[string]any{"code": "raw-private-canary"}
			case "prefetch":
				kind = "observed"
				x = map[string]any{"backend_pid": 4321}
			case "deadline-renew":
				x["deadline_unix_ns"] = m.deadline.Add(time.Nanosecond).UnixNano()
			case "deadline-expired":
				x["deadline_unix_ns"] = time.Now().Add(-time.Second).UnixNano()
			case "unknown-command":
				openedTest(t, m)
				dir = bridgeOwner
				id = m.identities[dir]
				kind = "permit"
				x = map[string]any{"command": "X", "deadline_unix_ns": m.deadline.UnixNano()}
			case "early-observed", "missing-owner-eof":
				joinedTest(t, m)
				kind = "observed"
				x = map[string]any{"backend_pid": 4321}
			case "trailing":
				joinedTest(t, m)
				if m.closeHalf(bridgeOwner) != nil {
					t.Fatal("EOF")
				}
				feedTest(t, m, bridgeRoot, "observed", map[string]any{"backend_pid": 4321})
				if m.closeHalf(bridgeRoot) != nil {
					t.Fatal("root EOF")
				}
			}
			b := packetTest(t, m, dir, kind, x)
			switch mode {
			case "duplicate-key":
				b = bytes.Replace(b, []byte("\"kind\":\"admit\""), []byte("\"kind\":\"admit\",\"kind\":\"admit\""), 1)
			case "whitespace":
				b = append([]byte(" "), b...)
			case "empty":
				b = nil
			case "overflow":
				b = bytes.Repeat([]byte{'x'}, 1025)
			}
			if m.accept(dir, b, id) != errClient || m.live() {
				t.Fatal("invalid packet accepted")
			}
			if m.accept(bridgeRoot, packetTest(t, m, bridgeRoot, "admit", map[string]any{"deadline_unix_ns": m.deadline.UnixNano(), "target_sha256": m.binding.target}), m.identities[0]) != errClient {
				t.Fatal("restoration revived route")
			}
		})
	}
}
func TestBridgeExactPacketAndLifetimeCaps(t *testing.T) {
	// Arithmetic boundary uses explicitly synthetic counter state: legal semantic
	// packets are smaller and success requires seven, not eight, each direction.
	for _, mode := range []string{"packet-count", "byte-count"} {
		m := bridgeTest(t)
		b := packetTest(t, m, bridgeRoot, "admit", map[string]any{"deadline_unix_ns": m.deadline.UnixNano(), "target_sha256": m.binding.target})
		if mode == "packet-count" {
			m.counts[0] = 8
		} else {
			m.bytes[0] = 8192 - len(b) + 1
		}
		if m.accept(bridgeRoot, b, m.identities[0]) != errClient {
			t.Fatal("one-over budget", mode)
		}
	}
	m := bridgeTest(t)
	b := packetTest(t, m, bridgeRoot, "admit", map[string]any{"deadline_unix_ns": m.deadline.UnixNano(), "target_sha256": m.binding.target})
	m.bytes[0] = 8192 - len(b)
	if m.accept(bridgeRoot, b, m.identities[0]) != nil || m.bytes[0] != 8192 {
		t.Fatal("inclusive byte cap")
	}
}
func TestCredentialBodyIndependentBoundaries(t *testing.T) {
	body := func(groups []uint32) []byte {
		b := make([]byte, 28+4*len(groups))
		for i, v := range []uint32{0, 9002, 1001, 1001, 1001, 1001, uint32(len(groups))} {
			binary.LittleEndian.PutUint32(b[4*i:], v)
		}
		for i, v := range groups {
			binary.LittleEndian.PutUint32(b[28+4*i:], v)
		}
		return b
	}
	valid := body([]uint32{1004, 1001, 1003})
	id, e := credentialBody(valid)
	if e != nil || !id.same(identitiesTest()[1]) {
		t.Fatal("complete group comparison", e)
	}
	groups := make([]uint32, 15)
	for i := range groups {
		groups[i] = 1001 + uint32(i)
	}
	if _, e := credentialBody(body(groups)); e != nil {
		t.Fatal("15-group boundary")
	}
	for _, b := range [][]byte{nil, valid[:len(valid)-1], append(append([]byte(nil), valid...), 0), body(nil), body(append(groups, 2000)), body([]uint32{1001, 1001}), body([]uint32{1003}), append([]byte{1}, valid[1:]...)} {
		if _, e := credentialBody(b); e != errClient {
			t.Fatal("malformed credentials accepted")
		}
	}
	for _, v := range []any{id, bridgeTest(t), bridgeBinding{fixture: "private-binding-canary"}} {
		if strings.Contains(fmt.Sprintf("%v %#v", v, v), "private-binding-canary") || strings.Contains(fmt.Sprintf("%v %#v", v, v), "9002") {
			t.Fatal("metadata exposed")
		}
	}
}
