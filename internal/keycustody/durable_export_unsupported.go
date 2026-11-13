// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

type unsupportedAuditExportFiles struct{}

func newAuditExportFiles(*identityOwnerState) auditExportFiles { return unsupportedAuditExportFiles{} }
func (unsupportedAuditExportFiles) publish(context.Context, statecontrol.ExportBatch) error {
	return ErrUnsupported
}
func (unsupportedAuditExportFiles) revalidate(context.Context) error { return ErrUnsupported }
func (unsupportedAuditExportFiles) close() error                     { return nil }
