// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
	"testing"
)

func TestDurableCommandPureFixedRouteAndNullGate(t *testing.T) {
	for _, action := range []string{"provision", "start", "status"} {
		args := []string{action, "--config", "/usr/local/etc/aervium-control/config-v1.json"}
		if !commandShape(args) {
			t.Fatal("shape")
		}
		if b, e := RunDurableCommand(context.Background(), args); e == nil || b != nil {
			t.Fatal("nativegate")
		}
	}
	for _, args := range [][]string{nil, {"provision", "--config", "relative"}, {"provision", "--config", "/x/../y"}, {"provision", "--config", "/x", "--force"}, {"migrate", "--config", "/x"}} {
		if b, e := RunDurableCommand(context.Background(), args); e != operatorprotocol.ErrProtocol || b != nil {
			t.Fatal("badcommand")
		}
	}
	b, status := DurableCommandFailure(errIdentityLifetimeShutdown)
	if string(b) != "recovery-required\n" || status != 3 {
		t.Fatal("cleanupcategory")
	}
}
