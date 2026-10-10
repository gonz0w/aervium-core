// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import "errors"

var ErrIdentitySources = errors.New("identity source custody rejected")
var ErrIdentitySourcesUnsupported = errors.New("identity source custody unsupported")
