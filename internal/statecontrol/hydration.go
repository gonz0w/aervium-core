// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"unicode/utf8"

	"github.com/gonz0w/aervium-core/internal/policy"
)

type lifetime struct {
	kind       uint16
	generation uint64
	slot       uint32
	secret     [16]byte
	arn        [32]byte
}
type hydration struct {
	c               *Control
	state           HydratedState
	objects         map[string]lifetime
	secretIDs       map[[16]byte]bool
	keys            map[[16]byte]bool
	principals      map[string]int
	credentials     map[string]int
	bindings        uint64
	policyCount     uint64
	principalSlots  map[string]uint16
	credentialSlots map[string]uint16
	policySlots     map[string]uint16
}

// LoadState holds the original account anchor while streaming every fixed
// relation. No page is a readiness proof; expired dependencies refuse without
// renewing rollback time. Raw policy/audit/retired DER are discarded per page.
func (c *Control) LoadState() (HydratedState, Outcome, error) {
	if c == nil || c.controlState == nil {
		return HydratedState{}, Outcome{}, ErrRejected
	}
	h := &hydration{c: c, objects: make(map[string]lifetime), secretIDs: make(map[[16]byte]bool), keys: make(map[[16]byte]bool), principals: make(map[string]int), credentials: make(map[string]int)}
	out, err := c.executeMode(func(ctx context.Context) error {
		var e error
		h.state.Control, e = c.loadRestart(ctx)
		if e != nil {
			return e
		}
		if h.foreign(ctx) != nil || h.wrapping(ctx) != nil || h.history(ctx) != nil || h.livePrincipals(ctx) != nil || h.policies(ctx) != nil || h.liveCredentials(ctx) != nil || h.secrets(ctx) != nil || h.endpoint(ctx) != nil || h.audit(ctx) != nil || h.foreign(ctx) != nil || h.complete(ctx) != nil {
			return ErrRejected
		}
		return nil
	}, true)
	if err != nil {
		return HydratedState{}, out, err
	}
	return h.state, out, nil
}
func (h *hydration) args(extra ...any) []any {
	return append([]any{h.c.binding.Environment[:], h.c.binding.Account[:]}, extra...)
}
func (h *hydration) foreign(ctx context.Context) error {
	rows, e := h.c.read(ctx, qForeign, 'T', h.args()...)
	if e != nil || len(rows) != 1 {
		return ErrRejected
	}
	for _, b := range rows[0] {
		if string(b) != "f" {
			return ErrRejected
		}
	}
	return nil
}
func (h *hydration) wrapping(ctx context.Context) error {
	rows, e := h.c.read(ctx, qLifetimes, 'T')
	if e != nil || len(rows) != int(h.state.Control.WrappingLifetimes) {
		return ErrRejected
	}
	for _, r := range rows {
		id, ok := id16(r[2])
		if !ok || h.keys[id] || !h.c.bound(r) {
			return ErrRejected
		}
		h.keys[id] = true
	}
	return nil
}
func id16(b []byte) (id [16]byte, ok bool) {
	v, ok := bytea(b, 16)
	if ok {
		copy(id[:], v)
		ok = id != ([16]byte{})
	}
	return id, ok
}
func u64bytes(b []byte) (uint64, bool) {
	v, ok := bytea(b, 8)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint64(v), true
}
func utcAt(r [][]byte, i int) (UTC, error) {
	s, a := decimal(r[i], 253402300799)
	n, b := decimal(r[i+1], 999999999)
	if !a || !b || s > 253402300799 || n > 999999999 {
		return UTC{}, ErrRejected
	}
	return UTC{int64(s), int32(n)}, nil
}
func beforeOrEqual(a, b UTC) bool {
	return a.Seconds < b.Seconds || a.Seconds == b.Seconds && a.Nanoseconds <= b.Nanoseconds
}
func boundedBytes(b []byte, max int) ([]byte, bool) {
	if len(b) < 4 || len(b) > 2+max*2 || (len(b)-2)%2 != 0 {
		return nil, false
	}
	return bytea(b, (len(b)-2)/2)
}
func publicID(id string, kind uint16, g uint64) bool {
	prefixes := [4]string{"AIDA", "AROA", "AKIA", "ASIA"}
	if kind < 1 || kind > 4 {
		return false
	}
	n := 20
	if kind <= 2 {
		n = 21
	}
	if len(id) != n || id[:4] != prefixes[kind-1] {
		return false
	}
	for _, b := range []byte(id[4:]) {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", rune(b)) {
			return false
		}
	}
	if kind <= 2 {
		v, ok := bootstrapGeneration("AIDA" + id[4:])
		return ok && v == g && g != 0
	}
	return g != 0
}
func (h *hydration) history(ctx context.Context) error {
	var cursor uint64
	generations := make(map[uint64]bool)
	for {
		rows, e := h.c.read(ctx, qObjects, 'T', h.args(int32(cursor))...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			kind, a := decimal(r[3], 4)
			slot, b := decimal(r[4], 65536)
			g, d := u64bytes(r[5])
			id := string(r[2])
			if !h.c.bound(r) || !a || kind < 1 || kind > 4 || !b || slot <= cursor || slot > 65536 || !d || g == 0 || g > h.state.Control.AllocationFloor || generations[g] || len(h.objects) >= 65536 || !publicID(id, uint16(kind), g) {
				return ErrRejected
			}
			if _, found := h.objects[id]; found {
				return ErrRejected
			}
			l := lifetime{kind: uint16(kind), generation: g, slot: uint32(slot)}
			if kind <= 2 {
				arn := string(r[7])
				prefix := "arn:aws:iam::" + string(h.c.binding.Account[:]) + ":"
				suffix := "user/"
				if kind == 2 {
					suffix = "role/"
				}
				if r[6] != nil || r[7] == nil || !strings.HasPrefix(arn, prefix+suffix) || !originalARN(arn, string(h.c.binding.Account[:]), uint16(kind)) {
					return ErrRejected
				}
				l.arn = sha256.Sum256(r[7])
			} else {
				var ok bool
				l.secret, ok = id16(r[6])
				if !ok || r[7] != nil || h.secretIDs[l.secret] {
					return ErrRejected
				}
				h.secretIDs[l.secret] = true
			}
			h.objects[id] = l
			generations[g] = true
			cursor = slot
		}
	}
	b, ok := h.objects[h.state.Control.BootstrapID]
	if !ok || b.kind != 1 || b.generation != h.state.Control.BootstrapGeneration {
		return ErrRejected
	}
	return nil
}
func nameOK(s string, min, max int) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for _, b := range []byte(s) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("_+=,.@-", rune(b))) {
			return false
		}
	}
	return true
}
func pathOK(s string) bool {
	if len(s) < 1 || len(s) > 512 || s[0] != '/' || s[len(s)-1] != '/' {
		return false
	}
	for _, b := range []byte(s) {
		if b < 33 || b > 126 {
			return false
		}
	}
	return true
}
func descriptionOK(s string) bool {
	if len(s) > 2000 || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 1000 {
		return false
	}
	for _, r := range s {
		if r != '\t' && r != '\n' && r != '\r' && (r < 32 || r > 255) {
			return false
		}
	}
	return true
}
func (h *hydration) livePrincipals(ctx context.Context) error {
	var kind, slot uint64
	names := make(map[string]bool)
	for {
		rows, e := h.c.read(ctx, qPrincipals, 'T', h.args(int32(kind), int32(slot))...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		r := rows[0]
		k, a := decimal(r[3], 2)
		s, b := decimal(r[4], 100)
		id := string(r[2])
		l, found := h.objects[id]
		if !h.c.bound(r) || !a || k < 1 || k > 2 || !b || s < 1 || s > 100 || k < kind || k == kind && s <= slot || !found || l.kind != uint16(k) || len(h.state.Principals) >= 200 {
			return ErrRejected
		}
		if _, exists := h.principals[id]; exists {
			return ErrRejected
		}
		p := Principal{ID: id, Kind: uint16(k), Generation: l.generation, Name: string(r[5]), Path: string(r[6])}
		p.Created, e = utcAt(r, 7)
		if e != nil || !beforeOrEqual(p.Created, h.state.Control.Watermark) || !nameOK(p.Name, 1, 64) || !pathOK(p.Path) {
			return ErrRejected
		}
		nameKey := string(r[3]) + ":" + strings.ToLower(p.Name)
		if names[nameKey] {
			return ErrRejected
		}
		names[nameKey] = true
		category := "user"
		if k == 2 {
			category = "role"
		}
		p.ARN = "arn:aws:iam::" + string(h.c.binding.Account[:]) + ":" + category + p.Path + p.Name
		if sha256.Sum256([]byte(p.ARN)) != l.arn {
			return ErrRejected
		}
		if k == 1 {
			for _, v := range r[9:] {
				if v != nil {
					return ErrRejected
				}
			}
		} else {
			if r[9] != nil {
				d := string(r[9])
				if !descriptionOK(d) {
					return ErrRejected
				}
				p.Description = &d
			}
			max, ok := decimal(r[10], 43200)
			raw, rawOK := boundedBytes(r[11], 262144)
			size, sizeOK := decimal(r[12], 2048)
			if !ok || max < 3600 || max > 43200 || !rawOK || !sizeOK || size == 0 || size > 2048 || string(r[13]) != "1" || string(r[14]) != "1" {
				return ErrRejected
			}
			p.MaxSessionSeconds = uint32(max)
			p.Trust, e = h.trust(ctx, id, raw)
			if e != nil || p.Trust.Size != int(size) {
				return ErrRejected
			}
		}
		if h.principalSlots == nil {
			h.principalSlots = make(map[string]uint16)
		}
		h.principalSlots[id] = uint16(s)
		h.principals[id] = len(h.state.Principals)
		h.state.Principals = append(h.state.Principals, p)
		kind, slot = k, s
	}
	rows, e := h.c.read(ctx, qBindingCount, 'T')
	if e != nil || len(rows) != 1 {
		return ErrRejected
	}
	n, ok := decimal(rows[0][0], 409600)
	if !ok || n != h.bindings {
		return ErrRejected
	}
	return nil
}
func (h *hydration) policies(ctx context.Context) error {
	var kind uint64
	owner, name := "", ""
	slots := make(map[string][11]bool)
	sizes := make(map[string]int)
	for {
		rows, e := h.c.read(ctx, qPolicies, 'T', h.args(int32(kind), owner, name)...)
		if e != nil {
			return e
		}
		if len(rows) == 0 {
			break
		}
		r := rows[0]
		id := string(r[2])
		k, a := decimal(r[3], 2)
		n := string(r[4])
		slot, b := decimal(r[5], 10)
		raw, c := boundedBytes(r[6], 262144)
		size, d := decimal(r[7], 10240)
		pi, found := h.principals[id]
		if !h.c.bound(r) || !a || k < 1 || k > 2 || !b || slot == 0 || slot > 10 || !c || !d || size == 0 || size > 10240 || string(r[8]) != "1" || !found || h.state.Principals[pi].Kind != uint16(k) || !nameOK(n, 1, 128) || k < kind || k == kind && (id < owner || id == owner && n <= name) {
			return ErrRejected
		}
		ss := slots[id]
		if ss[slot] || len(h.state.Principals[pi].Policies) >= 10 {
			return ErrRejected
		}
		ss[slot] = true
		slots[id] = ss
		doc, e := policy.Parse(string(raw), string(h.c.binding.Account[:]))
		if e != nil || doc.Size != int(size) {
			return ErrRejected
		}
		sizes[id] += doc.Size
		limit := 2048
		if k == 2 {
			limit = 10240
		}
		if sizes[id] > limit {
			return ErrRejected
		}
		h.state.Principals[pi].Policies = append(h.state.Principals[pi].Policies, InlinePolicy{n, doc})
		if h.policySlots == nil {
			h.policySlots = make(map[string]uint16)
		}
		h.policySlots[id+"\x00"+n] = uint16(slot)
		h.policyCount++
		kind, owner, name = k, id, n
	}
	return nil
}

func (h *hydration) complete(ctx context.Context) error {
	rows, e := h.c.read(ctx, qCounts, 'T')
	if e != nil || len(rows) != 1 {
		return ErrRejected
	}
	if h.state.Endpoint.Lifetimes < 0 || h.state.Endpoint.Lifetimes > 4096 || h.state.Endpoint.Certificates < 0 || h.state.Endpoint.Certificates > 4096 {
		return ErrRejected
	}
	wanted := []uint64{1, uint64(len(h.keys)), uint64(len(h.keys)), 1, uint64(len(h.objects)), 1, uint64(len(h.principals)), h.policyCount, h.bindings, uint64(len(h.credentials)), uint64(len(h.credentials)), h.state.Audit.Records, 1, uint64(h.state.Endpoint.Lifetimes), uint64(h.state.Endpoint.Certificates), 3, 1}
	for i, b := range rows[0] {
		n, ok := decimal(b, 9223372036854775807)
		if !ok || n != wanted[i] {
			return ErrRejected
		}
	}
	return nil
}

func originalARN(arn, account string, kind uint16) bool {
	category := "user"
	if kind == 2 {
		category = "role"
	} else if kind != 1 {
		return false
	}
	prefix := "arn:aws:iam::" + account + ":" + category
	if !strings.HasPrefix(arn, prefix) {
		return false
	}
	resource := arn[len(prefix):]
	slash := strings.LastIndexByte(resource, '/')
	return slash >= 0 && pathOK(resource[:slash+1]) && nameOK(resource[slash+1:], 1, 64)
}
