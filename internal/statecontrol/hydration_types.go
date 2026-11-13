// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/durableendpoint"
	"github.com/gonz0w/aervium-core/internal/policy"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

// HydratedState is detached, bounded restart material, not live authority.
// Raw policy/retired ARN/audit/retired DER pages are never retained here. Parent
// key/clock/custody admission must authenticate every sealed material record.
type HydratedState struct {
	Control     RestartControl
	Principals  []Principal
	Credentials []Credential
	Audit       durableaudit.Summary
	Endpoint    EndpointMaterial
}
type Principal struct {
	ID                string
	Kind              uint16
	Generation        uint64
	Name, Path, ARN   string
	Created           UTC
	Description       *string
	MaxSessionSeconds uint32
	Trust             policy.TrustDocument
	Policies          []InlinePolicy
}
type InlinePolicy struct {
	Name     string
	Document policy.Document
}
type SealedRecord struct {
	Context secretformat.Context
	Bytes   []byte
}
type Credential struct {
	ID, OwnerID         string
	Kind                uint16
	Generation          uint64
	Status, SessionName string
	TokenHash           [32]byte
	Issued, Expires     UTC
	Secret              SealedRecord
}

func (HydratedState) String() string     { return "[durable hydrated metadata redacted]" }
func (v HydratedState) GoString() string { return v.String() }
func (SealedRecord) String() string      { return "[durable sealed material redacted]" }
func (v SealedRecord) GoString() string  { return v.String() }
func (Credential) String() string        { return "[durable credential metadata redacted]" }
func (v Credential) GoString() string    { return v.String() }

// EndpointMaterial carries only detached supplied bytes, not validator state.
type EndpointMaterial struct {
	Secrets                 [3]durableendpoint.SecretRow
	CA, Leaf                []byte
	Lifetimes, Certificates int
}

func (EndpointMaterial) String() string     { return "[endpoint material redacted]" }
func (v EndpointMaterial) GoString() string { return v.String() }
func (Principal) String() string            { return "[principal metadata redacted]" }
func (v Principal) GoString() string        { return v.String() }
