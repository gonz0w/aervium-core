// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func (unsupportedHeldControlSources) privateAccount(context.Context) ([12]byte, error) {
	return [12]byte{}, ErrUnsupported
}
func (unsupportedHeldControlSources) openPrivateKey(context.Context, localidentity.Credentials) error {
	return ErrUnsupported
}
func (unsupportedHeldControlSources) checkPrivateMaterial(context.Context, localidentity.Credentials, statecontrol.HydratedState, statecontrol.UTC) (*durablePrivateMaterial, error) {
	return nil, ErrUnsupported
}
func (unsupportedHeldControlSources) sealPrivate(context.Context, localidentity.Credentials, *durableSealTicket, []byte) ([]byte, error) {
	return nil, ErrUnsupported
}
