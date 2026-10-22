// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

const MaxStateRecordBytes = 65536
const (
	StateControl uint16 = 1 + iota
	StatePrincipal
	StateCredential
	StateAudit
	StateEndpoint
	StateEnd
)

type StateRecord struct {
	Kind    uint16
	Payload []byte
}
type StateIterator struct{ *iteratorState }
type iteratorState struct {
	state  HydratedState
	phase  uint16
	index  int
	failed bool
}

// Iterator emits one bounded canonical JSON value per record, never a whole
// snapshot. These bytes are detached input, not an admission capability.
func (s HydratedState) Iterator() *StateIterator {
	return &StateIterator{&iteratorState{state: s, phase: StateControl, failed: len(s.Principals) > 200 || len(s.Credentials) > 1200}}
}
func (i *StateIterator) Next() (StateRecord, bool, error) {
	if i == nil || i.iteratorState == nil || i.failed {
		return StateRecord{}, false, ErrRejected
	}
	if i.phase > StateEnd {
		return StateRecord{}, false, nil
	}
	var v any
	kind := i.phase
	switch i.phase {
	case StateControl:
		v = i.state.Control
		i.phase++
	case StatePrincipal:
		if i.index == len(i.state.Principals) {
			i.phase++
			i.index = 0
			return i.Next()
		}
		v = i.state.Principals[i.index]
		i.index++
	case StateCredential:
		if i.index == len(i.state.Credentials) {
			i.phase++
			i.index = 0
			return i.Next()
		}
		v = i.state.Credentials[i.index]
		i.index++
	case StateAudit:
		v = i.state.Audit
		i.phase++
	case StateEndpoint:
		v = i.state.Endpoint
		i.phase++
	case StateEnd:
		v = struct{ Principals, Credentials int }{len(i.state.Principals), len(i.state.Credentials)}
		i.phase++
	default:
		i.failed = true
		return StateRecord{}, false, ErrRejected
	}
	b, e := canonicalJSON(v)
	if e != nil || len(b) > MaxStateRecordBytes {
		i.failed = true
		return StateRecord{}, false, ErrRejected
	}
	return StateRecord{kind, b}, true, nil
}

// StateAssembler accepts only ordered, canonical, fixed typed buckets. It
// validates transport shape/context/bounds, never authenticates material or
// substitutes for the parent's catalog/key/clock/custody admission.
type StateAssembler struct{ *assemblerState }
type assemblerState struct {
	state         HydratedState
	phase         uint16
	failed, ended bool
	bytes         int
	ids           map[string]bool
}

func NewStateAssembler() *StateAssembler {
	return &StateAssembler{&assemblerState{ids: make(map[string]bool)}}
}
func (a *StateAssembler) Add(r StateRecord) error {
	if a == nil || a.assemblerState == nil {
		return ErrRejected
	}
	if a.failed || a.ended || len(r.Payload) == 0 || len(r.Payload) > MaxStateRecordBytes || a.bytes > 64*1024*1024-len(r.Payload) {
		a.failed = true
		return ErrRejected
	}
	a.bytes += len(r.Payload)
	fail := func() error { a.failed = true; return ErrRejected }
	if a.phase == 0 && r.Kind != StateControl {
		return fail()
	}
	var dst any
	switch r.Kind {
	case StateControl:
		if a.phase != 0 {
			return fail()
		}
		dst = &a.state.Control
	case StatePrincipal:
		if a.phase > StatePrincipal || a.phase == 0 || len(a.state.Principals) >= 200 {
			return fail()
		}
		dst = &Principal{}
	case StateCredential:
		if a.phase > StateCredential || a.phase == 0 || len(a.state.Credentials) >= 1200 {
			return fail()
		}
		dst = &Credential{}
	case StateAudit:
		if a.phase > StateCredential || a.phase == 0 {
			return fail()
		}
		dst = &a.state.Audit
	case StateEndpoint:
		if a.phase != StateAudit {
			return fail()
		}
		dst = &a.state.Endpoint
	case StateEnd:
		if a.phase != StateEndpoint {
			return fail()
		}
		dst = &struct{ Principals, Credentials int }{}
	default:
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(r.Payload))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return fail()
	}
	canonical, e := canonicalJSON(dst)
	if e != nil || !bytes.Equal(canonical, r.Payload) {
		return fail()
	}
	switch v := dst.(type) {
	case *RestartControl:
		g, ok := bootstrapGeneration(v.BootstrapID)
		if !validBinding(v.Binding) || !validKey(v.ActiveKey) || !validUTC(v.Watermark) || v.BootstrapGeneration == 0 || !ok || g != v.BootstrapGeneration || v.AllocationFloor < v.BootstrapGeneration || v.Attempts > 16777216 || v.WrappingLifetimes < 1 || v.WrappingLifetimes > 4096 {
			return fail()
		}
	case *Principal:
		if (v.Kind != 1 && v.Kind != 2) || a.ids[v.ID] || !publicID(v.ID, v.Kind, v.Generation) || v.Generation > a.state.Control.AllocationFloor || len(v.Policies) > 10 || !nameOK(v.Name, 1, 64) || !pathOK(v.Path) || !originalARN(v.ARN, string(a.state.Control.Binding.Account[:]), v.Kind) || !validUTC(v.Created) {
			return fail()
		}
		category := "user"
		if v.Kind == 2 {
			category = "role"
		}
		if v.ARN != "arn:aws:iam::"+string(a.state.Control.Binding.Account[:])+":"+category+v.Path+v.Name {
			return fail()
		}
		count := 0
		for _, p := range a.state.Principals {
			if p.Kind == v.Kind {
				count++
			}
		}
		if count >= 100 {
			return fail()
		}
		a.ids[v.ID] = true
		a.state.Principals = append(a.state.Principals, *v)
	case *Credential:
		if (v.Kind != 3 && v.Kind != 4) || a.ids[v.ID] || !a.ids[v.OwnerID] || !publicID(v.ID, v.Kind, v.Generation) || v.Generation > a.state.Control.AllocationFloor || len(v.Secret.Bytes) != 106 || v.Secret.Context.Environment != a.state.Control.Binding.Environment || v.Secret.Context.Account != string(a.state.Control.Binding.Account[:]) {
			return fail()
		}
		ownerOK := false
		count := 0
		for _, p := range a.state.Principals {
			if p.ID == v.OwnerID {
				ownerOK = p.Kind == v.Kind-2
			}
		}
		for _, c := range a.state.Credentials {
			if c.Kind == v.Kind {
				count++
			}
		}
		if !ownerOK || v.Kind == 3 && count >= 200 || v.Kind == 4 && count >= 1000 || v.Secret.Context.Record == (secretformat.ID{}) || v.Secret.Context.WrappingKey == (secretformat.ID{}) || uint16(v.Secret.Context.Purpose) != v.Kind-2 || !credentialEnvelope(v.Secret.Bytes, byte(v.Secret.Context.Purpose), [16]byte(v.Secret.Context.WrappingKey)) {
			return fail()
		}
		a.ids[v.ID] = true
		a.state.Credentials = append(a.state.Credentials, *v)
	case *EndpointMaterial:
		if len(v.CA) == 0 || len(v.CA) > 8192 || len(v.Leaf) == 0 || len(v.Leaf) > 8192 || v.Lifetimes < 3 || v.Lifetimes > 4096 || v.Certificates < 2 || v.Certificates > 4096 {
			return fail()
		}
		seen := make(map[[16]byte]bool)
		for i, s := range v.Secrets {
			if s.Binding.Environment != a.state.Control.Binding.Environment || s.Binding.Account != string(a.state.Control.Binding.Account[:]) || s.RecordID == ([16]byte{}) || s.WrappingKeyID == ([16]byte{}) || seen[s.RecordID] || int(s.Purpose) != i+3 || s.Slot < 1 || s.Slot > 2 || s.EnvelopeContract != 1 || s.PayloadContract != 1 || !endpointEnvelopeShape(s.Envelope, s.Purpose, s.WrappingKeyID) {
				return fail()
			}
			seen[s.RecordID] = true
			for _, c := range a.state.Credentials {
				if [16]byte(c.Secret.Context.Record) == s.RecordID {
					return fail()
				}
			}
		}
	case *struct{ Principals, Credentials int }:
		if v.Principals != len(a.state.Principals) || v.Credentials != len(a.state.Credentials) {
			return fail()
		}
		a.ended = true
	}
	a.phase = r.Kind
	return nil
}
func (a *StateAssembler) Finish() (HydratedState, error) {
	if a == nil || a.assemblerState == nil || a.failed || !a.ended {
		return HydratedState{}, ErrRejected
	}
	a.failed = true
	return a.state, nil
}

// HTML escaping is unnecessary for private framed IPC and would multiply legal
// printable '<', '>' and '&' identity/policy paths into six bytes per rune.
func (StateIterator) String() string      { return "[state iterator redacted]" }
func (v StateIterator) GoString() string  { return v.String() }
func (StateAssembler) String() string     { return "[state assembler redacted]" }
func (v StateAssembler) GoString() string { return v.String() }
func canonicalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func endpointEnvelopeShape(b []byte, purpose uint16, key [16]byte) bool {
	if purpose < 3 || purpose > 5 || len(b) < 77 || len(b) > 4172 || purpose == 5 && len(b) != 108 {
		return false
	}
	payload := len(b) - 32
	if payload < 1 || payload > 4140 {
		return false
	}
	return bytes.Equal(b[:8], []byte("AERVSEC\x00")) && binary.BigEndian.Uint16(b[8:10]) == 1 && b[10] == 1 && uint16(b[11]) == purpose && bytes.Equal(b[12:28], key[:]) && binary.BigEndian.Uint32(b[28:32]) == uint32(payload)
}
