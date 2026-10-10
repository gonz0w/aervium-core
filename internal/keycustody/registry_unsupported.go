// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import "github.com/gonz0w/aervium-core/internal/localidentity"

type IdentitySources struct{}

func (IdentitySources) String() string     { return "[identity source custody redacted]" }
func (s IdentitySources) GoString() string { return s.String() }

func OpenIdentitySources() (*IdentitySources, error) { return nil, ErrIdentitySourcesUnsupported }
func (*IdentitySources) Inventory() (*localidentity.Inventory, error) {
	return nil, ErrIdentitySourcesUnsupported
}
func (*IdentitySources) HelperSHA256() ([32]byte, error) {
	return [32]byte{}, ErrIdentitySourcesUnsupported
}
func (*IdentitySources) Revalidate() error { return ErrIdentitySourcesUnsupported }
func (*IdentitySources) Close() error      { return ErrIdentitySourcesUnsupported }
