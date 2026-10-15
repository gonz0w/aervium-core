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

// Admit exactly these three literal entries once each in any enumeration order.
// Clone before sorting to preserve the caller's snapshot; the length check also
// bounds work before examining any untrusted entries.
func packetMeasurementEnvironment(env []string) bool {
	if len(env) != 3 {
		return false
	}
	actual := slices.Clone(env)
	slices.Sort(actual)
	return slices.Equal(actual, []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"})
}

func TestPacketMeasurementExactEnvironment(t *testing.T) {
	const path, lang, locale = "PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"
	for _, env := range [][]string{
		{path, lang, locale}, {path, locale, lang},
		{lang, path, locale}, {lang, locale, path},
		{locale, path, lang}, {locale, lang, path},
	} {
		before := slices.Clone(env)
		if !packetMeasurementEnvironment(env) {
			t.Fatal("exact environment permutation refused")
		}
		if !slices.Equal(env, before) {
			t.Fatal("environment snapshot mutated")
		}
	}
	for _, env := range [][]string{
		nil, {}, {path, lang}, {path, lang, lang}, {path, path, locale},
		{path, lang, locale, "HOME=synthetic"}, {path, lang, locale, locale},
		{path, lang, locale, ""}, {"PATH=/usr/bin", lang, locale},
		{path, "LANG=C.UTF-8", locale}, {path, lang, "LC_ALL="},
		{path, lang, "lc_all=C"}, {path, lang, "LC_ALL=C\x00"},
		{path, lang, "LC_ALL=C\n"}, {path, lang, "GODEBUG=synthetic"},
	} {
		before := slices.Clone(env)
		if packetMeasurementEnvironment(env) {
			t.Fatal("nonexact environment admitted")
		}
		if !slices.Equal(env, before) {
			t.Fatal("rejected environment snapshot mutated")
		}
	}
}
