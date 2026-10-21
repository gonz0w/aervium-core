// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import "github.com/gonz0w/aervium-core/internal/durableconfig"

type unsupportedHeldControlSources struct{}

func newHeldControlSources() heldControlSources { return unsupportedHeldControlSources{} }

func (unsupportedHeldControlSources) openConfig(string) (*durableconfig.Config, error) {
	return nil, ErrConfigUnsupported
}

func (unsupportedHeldControlSources) openKey(string, uint32) error { return ErrUnsupported }
func (unsupportedHeldControlSources) revalidate() error            { return ErrUnsupported }
func (unsupportedHeldControlSources) close() error                 { return nil }
