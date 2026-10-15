// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"slices"
	"testing"
)

func TestPacketMeasurementExactManualDispatch(t *testing.T) {
	good := []string{"binary", packetMeasurementRun, "-test.timeout=20s", "--", packetMeasurementSelector}
	if !packetMeasurementRequested(good) {
		t.Fatal("exact gate")
	}
	for i := 1; i < len(good); i++ {
		bad := slices.Clone(good)
		bad[i] += "x"
		if packetMeasurementRequested(bad) {
			t.Fatal("altered dispatch")
		}
	}
	for _, bad := range [][]string{nil, {"binary"}, append(slices.Clone(good), "extra"), good[:4], {"binary", "-test.run=.", "-test.timeout=20s", "--", packetMeasurementSelector}} {
		if packetMeasurementRequested(bad) {
			t.Fatal("broad dispatch")
		}
	}
}

const packetMeasurementRun = "-test.run=^TestNativePacketMeasurement$"
const packetMeasurementSelector = "aervium-native-packet-measurement-v1"

// Exact manual dispatch only. A normal native go test must skip the experiment.
// This is a dispatch gate, NOT signed-source/profile or native launch authority.
func packetMeasurementRequested(args []string) bool {
	return len(args) == 5 && args[1] == packetMeasurementRun && args[2] == "-test.timeout=20s" && args[3] == "--" && args[4] == packetMeasurementSelector
}
