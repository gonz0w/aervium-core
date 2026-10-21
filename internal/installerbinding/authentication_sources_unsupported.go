// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package installerbinding

import "context"

// No pathname, generic host filesystem or alternate credential fallback.
func (p *Plan) holdAuthenticationSources(context.Context, Provenance) (*authenticationSources, error) {
	return nil, ErrBinding
}
