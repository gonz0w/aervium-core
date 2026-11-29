// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/durableendpoint"
)

// FreshState is a bounded ciphertext/public-metadata packet, not permission to
// bootstrap. Fixed parent/worker state must bind its OWN successful registration
// and all four original guarded Seals before submitting this packet. A prior
// orphan registration or a parsed packet cannot resume first provisioning.
type FreshState struct {
	Binding                                        Binding
	Key                                            KeyLifetime
	UserID, AccessKeyID                            string
	UserGeneration, KeyGeneration, AllocationFloor uint64
	Created                                        UTC
	Signing                                        SealedRecord
	EndpointLifetimes                              [3]durableendpoint.LifetimeRow
	Certificates                                   [2]durableendpoint.CertificateRow
	EndpointSecrets                                [3]durableendpoint.SecretRow
	Active                                         durableendpoint.ActiveRow
	Audit                                          [2]durableaudit.EventRow
}

func (FreshState) String() string     { return "[fresh provision ciphertext metadata redacted]" }
func (v FreshState) GoString() string { return v.String() }
