// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/catalogbytes"
	"slices"
	"strconv"
	"sync"
	"time"
)

const bridgePacketBytes = 1024
const bridgePackets = 8
const bridgeLifetimeBytes = 8192

var bridgeLimits = catalogbytes.Limits{Bytes: bridgePacketBytes, Depth: 2, Nodes: 32, Container: 10, String: 64}

// Detached message metadata is not kernel/source authority. Only private host
// composition exists; no native constructor or public supplied-credential API.
type bridgeIdentity struct {
	pid, uid, euid, gid, egid uint32
	groups                    []uint32
}

func (bridgeIdentity) String() string     { return "[bridge identity redacted]" }
func (v bridgeIdentity) GoString() string { return v.String() }
func (v bridgeIdentity) valid() bool {
	if v.pid == 0 || v.pid > 2147483647 || v.uid != v.euid || v.gid != v.egid || len(v.groups) < 1 || len(v.groups) >= 16 || !slices.Contains(v.groups, v.gid) {
		return false
	}
	for _, id := range []uint32{v.uid, v.euid, v.gid, v.egid} {
		if id > 2147483647 {
			return false
		}
	}
	for i, id := range v.groups {
		if id > 2147483647 || i > 0 && id <= v.groups[i-1] {
			return false
		}
	}
	return true
}
func (v bridgeIdentity) same(w bridgeIdentity) bool {
	return v.valid() && w.valid() && v.pid == w.pid && v.uid == w.uid && v.euid == w.euid && v.gid == w.gid && v.egid == w.egid && slices.Equal(v.groups, w.groups)
}

// Parse only the bounded sockcred2 body shape from the reviewed amd64 snapshot.
// This is a byte-layer component, not native cmsg alignment/recvmsg qualification.
func credentialBody(b []byte) (bridgeIdentity, error) {
	if len(b) < 32 || len(b) > 88 || binary.LittleEndian.Uint32(b[:4]) != 0 {
		return bridgeIdentity{}, errClient
	}
	count := binary.LittleEndian.Uint32(b[24:28])
	if count == 0 || count >= 16 || len(b) != 28+4*int(count) {
		return bridgeIdentity{}, errClient
	}
	v := bridgeIdentity{pid: binary.LittleEndian.Uint32(b[4:8]), uid: binary.LittleEndian.Uint32(b[8:12]), euid: binary.LittleEndian.Uint32(b[12:16]), gid: binary.LittleEndian.Uint32(b[16:20]), egid: binary.LittleEndian.Uint32(b[20:24])}
	for i := 0; i < int(count); i++ {
		v.groups = append(v.groups, binary.LittleEndian.Uint32(b[28+4*i:32+4*i]))
	}
	// Kernel order can put primary first; reject duplicates, then compare sets.
	slices.Sort(v.groups)
	if !v.valid() {
		return bridgeIdentity{}, errClient
	}
	return v, nil
}

type bridgeDirection uint8

const (
	bridgeRoot bridgeDirection = iota
	bridgeOwner
)

type bridgeBinding struct{ fixture, attempt, peer, target string }

func (bridgeBinding) String() string     { return "[bridge binding redacted]" }
func (b bridgeBinding) GoString() string { return b.String() }
func fixedHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, v := range []byte(s) {
		if !(v >= '0' && v <= '9' || v >= 'a' && v <= 'f') {
			return false
		}
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func (b bridgeBinding) valid() bool {
	return fixedHex(b.fixture, 32) && fixedHex(b.attempt, 32) && fixedHex(b.target, 64) && (b.peer == "runtime" || b.peer == "migrator")
}

type bridgeMachine struct {
	mu             sync.Mutex
	ctx            context.Context
	binding        bridgeBinding
	identities     [2]bridgeIdentity
	counts, bytes  [2]int
	half           [2]bool
	deadline       time.Time
	phase, command int
	full           bool
	pid            int64
	failed, closed bool
	packet         func(bridgeDirection, []byte) []byte
}

func (*bridgeMachine) String() string     { return "[fixture bridge redacted]" }
func (m *bridgeMachine) GoString() string { return m.String() }
func newHostBridge(ctx context.Context, b bridgeBinding, ids [2]bridgeIdentity) (*bridgeMachine, error) {
	if ctx == nil || ctx.Err() != nil || !b.valid() || !ids[0].valid() || !ids[1].valid() || ids[0].uid != 0 || ids[1].uid == 0 || ids[0].pid == ids[1].pid {
		return nil, errClient
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return nil, errClient
	}
	for i := range ids {
		ids[i].groups = slices.Clone(ids[i].groups)
	}
	return &bridgeMachine{ctx: ctx, binding: b, identities: ids, deadline: d}, nil
}
func (m *bridgeMachine) liveLocked() bool {
	return !m.failed && !m.closed && m.ctx.Err() == nil && time.Now().Before(m.deadline)
}
func (m *bridgeMachine) live() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.liveLocked() }
func (m *bridgeMachine) fail()      { m.mu.Lock(); m.failed = true; m.mu.Unlock() }
func number(m map[string]any, key string) (int64, bool) {
	n, ok := m[key].(json.Number)
	if !ok {
		return 0, false
	}
	i, e := strconv.ParseInt(string(n), 10, 64)
	return i, e == nil
}
func (m *bridgeMachine) accept(dir bridgeDirection, data []byte, identity bridgeIdentity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	reject := func() error { m.failed = true; return errClient }
	if dir > bridgeOwner || !m.liveLocked() || m.half[dir] || !m.identities[dir].same(identity) {
		return reject()
	}
	if len(data) == 0 || len(data) > bridgePacketBytes || m.counts[dir] >= m.packetCap() || len(data) > m.byteCap()-m.bytes[dir] {
		return reject()
	}
	m.bytes[dir] += len(data)
	if catalogbytes.Validate(data, bridgeLimits) != nil {
		return reject()
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var v map[string]any
	if decoder.Decode(&v) != nil || v == nil {
		return reject()
	}
	seq, ok := number(v, "seq")
	if !ok || seq != int64(m.counts[dir]) || v["fixture_id"] != m.binding.fixture || v["attempt_id"] != m.binding.attempt || v["peer"] != m.binding.peer {
		return reject()
	}
	m.counts[dir]++
	kind, ok := v["kind"].(string)
	if !ok {
		return reject()
	}
	if kind == "failed" {
		if len(v) != 6 || v["code"] != "observation" && v["code"] != "query" && v["code"] != "cleanup" {
			return reject()
		}
		return reject()
	}
	deadline := func() bool {
		ns, ok := number(v, "deadline_unix_ns")
		if !ok || ns <= 0 || ns > m.deadline.UnixNano() {
			return false
		}
		// Keep the original wall/monotonic correspondence. Re-anchoring to a
		// later time.Now sample can weaken a caller deadline by clock jitter.
		tightened := m.deadline.Add(time.Duration(ns - m.deadline.UnixNano()))
		if !time.Now().Before(tightened) {
			return false
		}
		if tightened.Before(m.deadline) {
			m.deadline = tightened
		}
		return true
	}
	switch m.phase {
	case 0:
		if dir != bridgeRoot || kind != "admit" || len(v) != m.admitFields() || !m.admitProfile(v) || v["target_sha256"] != m.binding.target || !deadline() {
			return reject()
		}
		m.phase = 1
	case 1:
		pid, ok := number(v, "backend_pid")
		if dir != bridgeOwner || kind != "opened" || len(v) != 6 || !ok || pid <= 0 || pid > 2147483647 {
			return reject()
		}
		m.pid = pid
		m.phase = 2
	case 2:
		if dir != bridgeOwner || kind != "permit" || len(v) != 7 || m.command >= m.commandCap() || v["command"] != m.commandLabelAt(m.command) || !deadline() {
			return reject()
		}
		m.phase = 3
	case 3:
		if dir != bridgeRoot || kind != "permitted" || len(v) != 7 || v["command"] != m.commandLabelAt(m.command) || !deadline() {
			return reject()
		}
		m.command++
		m.phase = 2
		if m.command == m.commandCap() {
			m.phase = 4
		}
	case 4:
		pid, ok := number(v, "backend_pid")
		if dir != bridgeOwner || kind != "joined" || len(v) != 7 || !ok || pid != m.pid || !deadline() {
			return reject()
		}
		m.phase = 5
	case 5:
		pid, ok := number(v, "backend_pid")
		if dir != bridgeRoot || kind != "observed" || len(v) != 6 || !ok || pid != m.pid || !m.half[bridgeOwner] {
			return reject()
		}
		m.phase = 6
	default:
		return reject()
	}
	return nil
}
func (m *bridgeMachine) message(dir bridgeDirection, kind string, extra map[string]any) error {
	m.mu.Lock()
	if dir > bridgeOwner {
		m.failed = true
		m.mu.Unlock()
		return errClient
	}
	v := map[string]any{"kind": kind, "seq": int64(m.counts[dir]), "fixture_id": m.binding.fixture, "attempt_id": m.binding.attempt, "peer": m.binding.peer}
	for k, value := range extra {
		if _, ok := v[k]; ok {
			m.failed = true
			m.mu.Unlock()
			return errClient
		}
		v[k] = value
	}
	identity := m.identities[dir]
	m.mu.Unlock()
	if m.full && kind == "admit" {
		v["profile"] = int64(2)
	}
	b, e := catalogbytes.Encode(v, bridgeLimits)
	if e != nil {
		m.fail()
		return errClient
	}
	if m.packet != nil {
		b = m.packet(dir, b)
	}
	return m.accept(dir, b, identity)
}
func (m *bridgeMachine) closeHalf(dir bridgeDirection) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if dir > bridgeOwner || !m.liveLocked() || m.half[dir] || dir == bridgeOwner && m.phase != 5 || dir == bridgeRoot && m.phase != 6 {
		m.failed = true
		return errClient
	}
	m.half[dir] = true
	return nil
}
func (m *bridgeMachine) effective(ctx context.Context) (context.Context, context.CancelFunc, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || !m.liveLocked() {
		m.failed = true
		return nil, nil, errClient
	}
	d := m.deadline
	if old, ok := ctx.Deadline(); ok && old.Before(d) {
		// A caller context carries its own monotonic deadline. Retain it
		// directly before serializing a permit; converting its wall timestamp
		// through the original attempt's clock sample can weaken that bound.
		if old.UnixNano() > d.UnixNano() {
			m.failed = true
			return nil, nil, errClient
		}
		d = old
	}
	m.deadline = d
	work, cancel := context.WithDeadline(ctx, d)
	return work, cancel, nil
}
func (m *bridgeMachine) complete() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.liveLocked() && m.phase == 6 && m.half[0] && m.half[1] && m.counts == [2]int{m.commandCap() + 2, m.commandCap() + 2}
}
