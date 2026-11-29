// SPDX-License-Identifier: BSD-3-Clause
package operatorprotocol_test

import (
	"bytes"
	op "github.com/gonz0w/aervium-core/internal/operatorprotocol"
	"testing"
)

// Existing checked-in public config metadata only; no credential/profile parse.
func TestInstallOperatorPureExplicitResult(t *testing.T) {
	r := request(t, "install")
	if r.Action() != op.Install {
		t.Fatal("installrequest")
	}
	b, e := op.EncodeResult(r, op.Installed)
	want := []byte("{\"format\":\"aervium-operator-result\",\"version\":1,\"action\":\"install\",\"state\":\"installed\"}\n")
	if e != nil || !bytes.Equal(b, want) {
		t.Fatal("explicitresult", e)
	}
	if _, e := op.EncodeResult(r, op.Provisioned); e == nil {
		t.Fatal("implicitprovision")
	}
}
