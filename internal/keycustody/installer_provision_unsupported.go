// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package keycustody

import "context"

func (*installerOriginalProvision) sealOriginal(context.Context, *installerSealTicket, int) ([]byte, error) {
	return nil, ErrUnsupported
}
