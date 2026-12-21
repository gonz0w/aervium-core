// SPDX-License-Identifier: BSD-3-Clause
package recoverycheck

import (
	"encoding/base32"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/policy"
	"github.com/gonz0w/aervium-core/internal/secretformat"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Synthetic record headers only. No private material or valid certificates.
func frame(purpose, version byte) []byte {
	size := 108
	if purpose <= 2 {
		size = 106
	}
	wire := make([]byte, size)
	copy(wire, "AERVSEC\x00")
	wire[9], wire[10], wire[11], wire[12] = 1, 1, purpose, version
	wire[31] = byte(size - 32)
	return wire
}

func object(prefix string, generation uint64) string {
	var b [11]byte
	binary.BigEndian.PutUint64(b[:8], generation)
	n := 17
	if prefix == "AKIA" || prefix == "ASIA" {
		n = 16
	}
	return prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])[:n]
}

func user(name string, g uint64) statecontrol.Principal {
	return statecontrol.Principal{ID: object("AIDA", g), Kind: 1, Generation: g, Name: name, Path: "/", ARN: "arn:aws:iam::000000000001:user/" + name}
}

func key(owner string, id, version byte) statecontrol.Credential {
	return statecontrol.Credential{
		ID: object("AKIA", uint64(id)), OwnerID: owner, Kind: 3, Generation: uint64(id), Status: "Active", Issued: statecontrol.UTC{Seconds: 100},
		Secret: statecontrol.SealedRecord{Context: secretformat.Context{
			Environment: secretformat.ID{99}, Account: "000000000001", Record: secretformat.ID{id}, WrappingKey: secretformat.ID{version}, Purpose: secretformat.IAMSigning,
		}, Bytes: frame(1, version)},
	}
}

func fixture(version byte, reset bool) statecontrol.HydratedState {
	root, other := user("bootstrap", 1), user("operator", 2)
	role := statecontrol.Principal{ID: object("AROA", 3), Kind: 2, Generation: 3, Name: "reader", Path: "/", ARN: "arn:aws:iam::000000000001:role/reader", MaxSessionSeconds: 3600}
	role.Trust.Statements = []policy.TrustStatement{{Principals: []policy.TrustPrincipal{{UserID: other.ID}}}}
	role.Policies = []statecontrol.InlinePolicy{{Name: "read", Document: policy.Document{Statements: []policy.Statement{{Actions: []string{"iam:GetUser"}, Resources: []string{"*"}}}}}}
	s := statecontrol.HydratedState{
		Control: statecontrol.RestartControl{
			Binding: statecontrol.Binding{Environment: [16]byte{99}}, BootstrapID: root.ID, BootstrapGeneration: 1,
			AllocationFloor: 10, Watermark: statecontrol.UTC{Seconds: 200}, ActiveKey: statecontrol.KeyLifetime{ID: [16]byte{version}, Slot: uint16(version)},
			WrappingLifetimes: uint16(version), Attempts: 12,
		},
		Principals: []statecontrol.Principal{root, other, role},
		Audit:      durableaudit.Summary{Records: 8, PendingRecords: 2, PendingBytes: 900},
		Endpoint:   statecontrol.EndpointMaterial{Lifetimes: 3, Certificates: 2, CA: []byte{30}, Leaf: []byte{31}},
	}
	copy(s.Control.Binding.Account[:], "000000000001")
	if version == 2 {
		s.Control.Watermark.Seconds++
		s.Audit.Records += 2
		s.Audit.PendingRecords += 2
		s.Audit.PendingBytes += 900
	}
	normal, disabled := key(other.ID, 6, version), key(other.ID, 7, version)
	disabled.Status = "Inactive"
	if reset {
		s.Control.AllocationFloor = 11
		fresh := key(root.ID, 11, version)
		fresh.Issued = s.Control.Watermark
		normal.Status = "Inactive"
		s.Credentials = []statecontrol.Credential{fresh, normal, disabled}
		s.Endpoint.Lifetimes += 3
		s.Endpoint.Certificates += 2
		s.Endpoint.CA, s.Endpoint.Leaf = []byte{40}, []byte{41}
	} else {
		session := key(role.ID, 8, version)
		session.ID, session.Kind, session.Status = object("ASIA", 8), 4, ""
		session.SessionName, session.TokenHash, session.Expires = "reader", [32]byte{9}, statecontrol.UTC{Seconds: 1000}
		session.Secret.Context.Purpose, session.Secret.Bytes = secretformat.STSSigning, frame(2, version)
		s.Credentials = []statecontrol.Credential{key(root.ID, 4, version), key(root.ID, 5, version), normal, disabled, session}
	}
	for i, p := range []byte{3, 4, 5} {
		s.Endpoint.Secrets[i] = durableendpoint.SecretRow{
			Binding:  durableendpoint.Binding{Environment: s.Control.Binding.Environment, Account: "000000000001"},
			RecordID: [16]byte{s.Endpoint.CA[0] + p}, WrappingKeyID: [16]byte{version}, Purpose: uint16(p),
			Slot: 1, EnvelopeContract: 1, PayloadContract: 1, Envelope: frame(p, version),
		}
	}
	return s
}

func TestRecoveryAuthority(t *testing.T) {
	source, reset, rotated := fixture(1, false), fixture(2, true), fixture(2, false)
	slices.Reverse(reset.Principals)
	slices.Reverse(rotated.Credentials)
	if Restore(source.Iterator(), reset.Iterator()) != nil || Rotation(source.Iterator(), rotated.Iterator()) != nil {
		t.Fatal("valid operation rejected")
	}
	if Restore(source.Iterator(), rotated.Iterator()) == nil || Rotation(source.Iterator(), reset.Iterator()) == nil {
		t.Fatal("interchangeable recovery results")
	}
	if Restore(nil, reset.Iterator()) == nil || Rotation(source.Iterator(), nil) == nil {
		t.Fatal("missing records")
	}
}

func TestRecoveryDeletedBootstrap(t *testing.T) {
	source, reset := fixture(1, false), fixture(2, true)
	// The immutable control record outlives a deleted bootstrap user. A
	// same-name replacement cannot supply the missing principal.
	source.Credentials = source.Credentials[2:]
	if Restore(source.Iterator(), reset.Iterator()) != nil {
		t.Fatal("live bootstrap user with no keys refused")
	}
	source.Principals = source.Principals[1:]
	if Restore(source.Iterator(), reset.Iterator()) == nil {
		t.Fatal("deleted bootstrap recreated")
	}
	source.Principals = append(source.Principals, user("bootstrap", 9))
	if Restore(source.Iterator(), reset.Iterator()) == nil {
		t.Fatal("namesake accepted")
	}
}

type change func(*statecontrol.HydratedState)

func TestRecoveryRestoreRefusals(t *testing.T) {
	source := fixture(1, false)
	for name, mutate := range map[string]change{
		"no replacement": func(s *statecontrol.HydratedState) { s.Credentials = s.Credentials[1:] },
		"two replacements": func(s *statecontrol.HydratedState) {
			s.Control.AllocationFloor++
			k := key(s.Control.BootstrapID, 12, 2)
			k.Issued = s.Control.Watermark
			s.Credentials = append(s.Credentials, k)
		},
		"old bootstrap key": func(s *statecontrol.HydratedState) {
			s.Credentials = append(s.Credentials, key(s.Control.BootstrapID, 5, 2))
		},
		"reused retired record": func(s *statecontrol.HydratedState) { s.Credentials[0].Secret.Context.Record = secretformat.ID{8} },
		"old generation":        func(s *statecontrol.HydratedState) { s.Credentials[0].Generation = 10 },
		"old issue time":        func(s *statecontrol.HydratedState) { s.Credentials[0].Issued.Seconds = 100 },
		"inactive replacement":  func(s *statecontrol.HydratedState) { s.Credentials[0].Status = "Inactive" },
		"other key active":      func(s *statecontrol.HydratedState) { s.Credentials[1].Status = "Active" },
		"lost disabled key":     func(s *statecontrol.HydratedState) { s.Credentials = s.Credentials[:2] },
		"surviving session": func(s *statecontrol.HydratedState) {
			s.Credentials = append(s.Credentials, fixture(2, false).Credentials[4])
		},
		"old CA":   func(s *statecontrol.HydratedState) { s.Endpoint.CA = source.Endpoint.CA },
		"old leaf": func(s *statecontrol.HydratedState) { s.Endpoint.Leaf = source.Endpoint.Leaf },
		"old cursor": func(s *statecontrol.HydratedState) {
			s.Endpoint.Secrets[2].RecordID = source.Endpoint.Secrets[2].RecordID
		},
		"lost history": func(s *statecontrol.HydratedState) { s.Endpoint.Lifetimes-- },
		"namesake": func(s *statecontrol.HydratedState) {
			s.Principals[0] = user("bootstrap", 9)
			s.Control.BootstrapID = s.Principals[0].ID
			s.Control.BootstrapGeneration = 9
			s.Credentials[0].OwnerID = s.Control.BootstrapID
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := fixture(2, true)
			mutate(&got)
			if Restore(source.Iterator(), got.Iterator()) != statecontrol.ErrRejected {
				t.Fatal("accepted incomplete reset")
			}
		})
	}
}

func TestRecoveryRotationRefusals(t *testing.T) {
	for name, mutate := range map[string]change{
		"changed session":     func(s *statecontrol.HydratedState) { s.Credentials[4].Expires.Seconds++ },
		"changed binding":     func(s *statecontrol.HydratedState) { s.Credentials[4].TokenHash[1]++ },
		"lost key":            func(s *statecontrol.HydratedState) { s.Credentials = s.Credentials[1:] },
		"revived key":         func(s *statecontrol.HydratedState) { s.Credentials[3].Status = "Active" },
		"changed signing ID":  func(s *statecontrol.HydratedState) { s.Credentials[2].Secret.Context.Record[1]++ },
		"replaced cursor":     func(s *statecontrol.HydratedState) { s.Endpoint.Secrets[2].RecordID[0]++ },
		"replaced CA":         func(s *statecontrol.HydratedState) { s.Endpoint.CA[0]++ },
		"old session version": func(s *statecontrol.HydratedState) { s.Credentials[4] = fixture(1, false).Credentials[4] },
	} {
		t.Run(name, func(t *testing.T) {
			got := fixture(2, false)
			mutate(&got)
			if Rotation(fixture(1, false).Iterator(), got.Iterator()) != statecontrol.ErrRejected {
				t.Fatal("accepted changed authority")
			}
		})
	}
}

func TestRecoveryCommonRefusals(t *testing.T) {
	for name, mutate := range map[string]change{
		"impossible byte delta": func(s *statecontrol.HydratedState) { s.Audit.PendingBytes = 901 },
		"malformed source time": func(s *statecontrol.HydratedState) { s.Credentials[1].Issued.Nanoseconds = -1 },
		"policy":                func(s *statecontrol.HydratedState) { s.Principals[2].Policies[0].Document.Statements[0].Deny = true },
		"trust": func(s *statecontrol.HydratedState) {
			s.Principals[2].Trust.Statements[0].Principals[0].UserID = s.Control.BootstrapID
		},
		"watermark":            func(s *statecontrol.HydratedState) { s.Control.Watermark.Seconds = 199 },
		"wrapping slot":        func(s *statecontrol.HydratedState) { s.Control.ActiveKey.Slot = 1 },
		"missing reservations": func(s *statecontrol.HydratedState) { s.Control.Attempts = 1 },
		"mixed wrapping versions": func(s *statecontrol.HydratedState) {
			s.Endpoint.Secrets[0].WrappingKeyID = [16]byte{1}
			s.Endpoint.Secrets[0].Envelope = frame(3, 1)
		},
		"missing audit pair": func(s *statecontrol.HydratedState) { s.Audit = fixture(1, false).Audit },
		"checkpoint moved":   func(s *statecontrol.HydratedState) { s.Audit.Records++ },
		"duplicate record": func(s *statecontrol.HydratedState) {
			s.Credentials[1].Secret.Context.Record = s.Credentials[0].Secret.Context.Record
		},
		"bad envelope": func(s *statecontrol.HydratedState) { s.Credentials[0].Secret.Bytes[0] = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			for _, reset := range []bool{false, true} {
				got := fixture(2, reset)
				mutate(&got)
				if compare(fixture(1, false).Iterator(), got.Iterator(), reset) != statecontrol.ErrRejected {
					t.Fatal("accepted invalid recovery")
				}
			}
		})
	}
}
