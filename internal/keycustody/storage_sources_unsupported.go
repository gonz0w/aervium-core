// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import "github.com/gonz0w/aervium-core/internal/durableconfig"

type unsupportedHeldStorageSources struct{}

func newHeldStorageSources() heldStorageSources { return unsupportedHeldStorageSources{} }

func (unsupportedHeldStorageSources) open(*durableconfig.Config) error { return ErrUnsupported }
func (unsupportedHeldStorageSources) acquireEnvironmentLock() error    { return ErrUnsupported }
func (unsupportedHeldStorageSources) revalidate() error                { return ErrUnsupported }
func (unsupportedHeldStorageSources) close() error                     { return nil }
