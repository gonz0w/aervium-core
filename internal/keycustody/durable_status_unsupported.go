// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

func statusHeldKeys(context.Context, *identityOwnerState, statecontrol.HydratedState) error {
	return ErrUnsupported
}

type unsupportedStatusProfile struct{}

func newStatusProfile(*identityOwnerState) statusProfileSources { return unsupportedStatusProfile{} }
func (unsupportedStatusProfile) check(context.Context, statecontrol.HydratedState) error {
	return ErrUnsupported
}
func (unsupportedStatusProfile) revalidate(context.Context) error { return ErrUnsupported }
func (unsupportedStatusProfile) close() error                     { return nil }
