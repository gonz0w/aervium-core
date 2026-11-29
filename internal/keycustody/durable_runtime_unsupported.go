//go:build !freebsd || !amd64

// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

func (unsupportedHeldControlSources) privateSTSPort(context.Context, localidentity.Credentials) (uint16, error) {
	return 0, errIdentityOwner
}

func (unsupportedHeldControlSources) privateRuntimePorts(context.Context, localidentity.Credentials) (uint16, uint16, error) {
	return 0, 0, errIdentityOwner
}
