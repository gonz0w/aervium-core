// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

type unsupportedInstallerPublishFiles struct{}

func newInstallerPublishFiles(heldStorageSources, *durableconfig.Config, localidentity.Credentials, uint32, uint32) installerPublishFiles {
	return unsupportedInstallerPublishFiles{}
}
func (unsupportedInstallerPublishFiles) preflight(context.Context) error { return ErrUnsupported }
func (unsupportedInstallerPublishFiles) create(context.Context, installerArtifact, []byte) error {
	return ErrUnsupported
}
func (unsupportedInstallerPublishFiles) revalidate(context.Context) error { return ErrUnsupported }
func (unsupportedInstallerPublishFiles) close() error                     { return nil }
