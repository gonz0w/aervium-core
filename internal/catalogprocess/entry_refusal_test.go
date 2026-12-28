// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestFullControllerAdmissionRequiresCleanEOF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithDeadline(context.Background(), start.Add(30*time.Second))
		defer cancel()
		first := start.Add(time.Second)
		want := installedAdmission{
			fixture:  strings.Repeat("a", 32),
			bundle:   strings.Repeat("b", 64),
			seed:     strings.Repeat("c", 64),
			deadline: start.Add(20 * time.Second).UnixNano(),
		}
		wire := installedTestWire(t, map[string]any{
			"kind": "fixture_admit", "version": 1,
			"fixture_id": want.fixture, "launch_manifest_sha256": want.bundle,
			"seed_sha256": want.seed, "deadline_unix_ns": want.deadline,
		})
		accept := func(r io.Reader) {
			t.Helper()
			if got, err := readFullHostAdmission(ctx, r, first); err != nil || got != want {
				t.Fatal("valid control failed", err)
			}
		}
		accept(bytes.NewReader(wire))
		for n := range len(wire) {
			got, err := readFullHostAdmission(ctx, bytes.NewReader(wire[:n]), first)
			if err == nil || got != (installedAdmission{}) {
				t.Fatalf("prefix of %d bytes did not fail closed", n)
			}
		}

		// A parsed frame remains provisional until the stream ends cleanly.
		frame := installedReadStep{b: wire}
		for _, tc := range []struct {
			name  string
			steps []installedReadStep
		}{
			{"immediate EOF", nil},
			{"NUL", []installedReadStep{{b: []byte{0}}}},
			{"LF", []installedReadStep{{b: []byte{'\n'}}}},
			{"no progress", []installedReadStep{{}, frame}},
			{"immediate error", []installedReadStep{{e: io.ErrClosedPipe}}},
			{"byte with error", []installedReadStep{{b: wire[:1], e: io.ErrUnexpectedEOF}}},
			{"error with last byte", []installedReadStep{{b: wire, e: io.ErrUnexpectedEOF}}},
			{"error after frame", []installedReadStep{frame, {e: io.ErrUnexpectedEOF}}},
			{"no progress after frame", []installedReadStep{frame, {}}},
			{"trailing NUL", []installedReadStep{frame, {b: []byte{0}, e: io.EOF}}},
		} {
			got, err := readFullHostAdmission(ctx, &installedStepReader{steps: tc.steps}, first)
			if err == nil || got != (installedAdmission{}) {
				t.Errorf("%s did not fail closed", tc.name)
			}
		}
		accept(&installedStepReader{steps: []installedReadStep{{b: wire, e: io.EOF}}})
	})
}
