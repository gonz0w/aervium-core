// SPDX-License-Identifier: BSD-3-Clause
package operatorprotocol

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// CheckPublicBinding compares detached public metadata only. It never returns
// or authenticates the bootstrap credential and does not require it to remain
// live. A parsed profile is not ownership, delivery, COMMIT or readiness proof.
func (p *Profile) CheckPublicBinding(config *durableconfig.Config, environment [16]byte, caDER []byte) error {
	if p == nil || environment == ([16]byte{}) || len(caDER) < 1 || len(caDER) > 8192 || p.CheckConfig(config) != nil || p.wire.EnvironmentID != hex.EncodeToString(environment[:]) {
		return ErrProtocol
	}
	actual, e := base64.StdEncoding.Strict().DecodeString(p.wire.CADER)
	if e != nil || !bytes.Equal(actual, caDER) {
		return ErrProtocol
	}
	return nil
}
