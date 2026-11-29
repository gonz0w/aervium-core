// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

func (h *nativeHeldControlSources) privateSTSPort(ctx context.Context, initial localidentity.Credentials) (uint16, error) {
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return 0, e
	}
	defer cancel()
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.privateLowerGuard(work, initial, true) {
		return 0, errIdentityOwner
	}
	port := h.values.Listen.STSPort
	if port < 1024 || !h.privateLowerGuard(work, initial, true) {
		return 0, errIdentityOwner
	}
	return port, nil
}

func (h *nativeHeldControlSources) privateRuntimePorts(ctx context.Context, initial localidentity.Credentials) (uint16, uint16, error) {
	work, cancel, e := privateAttempt(ctx)
	if e != nil {
		return 0, 0, e
	}
	defer cancel()
	h.operation.Lock()
	defer h.operation.Unlock()
	if !h.privateLowerGuard(work, initial, true) {
		return 0, 0, errIdentityOwner
	}
	a, b := h.values.Listen.IAMPort, h.values.Listen.STSPort
	if a < 1024 || b < 1024 || a == b || !h.privateLowerGuard(work, initial, true) {
		return 0, 0, errIdentityOwner
	}
	return a, b, nil
}
