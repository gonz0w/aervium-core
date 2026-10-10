// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

// ReadKeyFile has no pathname fallback on an unqualified platform.
func ReadKeyFile(_ string, _ uint32) (*secretformat.KeyRing, error) {
	return nil, ErrUnsupported
}

func ReadConfig(_ string) (*durableconfig.Config, error) {
	return nil, ErrConfigUnsupported
}
