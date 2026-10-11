// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import "errors"

var ErrIdentitySources = errors.New("identity source custody rejected")
var ErrIdentitySourcesUnsupported = errors.New("identity source custody unsupported")

// Failed unpublished construction has no returned handle. Native custody roots
// its state until process exit and preserves this private shutdown classification.
var errIdentitySourceRelease = errors.New("identity source custody release unconfirmed")
