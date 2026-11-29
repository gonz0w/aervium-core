// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

type unsupportedDatabaseSources struct{}

func newDatabaseSources(*durableconfig.Config) databaseSources { return unsupportedDatabaseSources{} }
func (unsupportedDatabaseSources) open(context.Context) error  { return ErrUnsupported }
func (unsupportedDatabaseSources) revalidate() error           { return ErrUnsupported }
func (unsupportedDatabaseSources) close() error                { return nil }

type unsupportedDatabaseChild struct{}

func newDatabaseChild(databaseSources) databaseChild { return unsupportedDatabaseChild{} }
func (unsupportedDatabaseChild) start(context.Context, []byte) (databaseworker.Response, error) {
	return 0, ErrUnsupported
}
func (unsupportedDatabaseChild) verify(context.Context) (databaseworker.Response, error) {
	return 0, ErrUnsupported
}
func (unsupportedDatabaseChild) close(context.Context) error { return nil }
