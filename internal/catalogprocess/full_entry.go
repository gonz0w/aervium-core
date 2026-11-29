// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"os"
	"slices"
	"strconv"
	"time"
)

// Original process metadata only. It selects no supplied executable, endpoint,
// hash, PID, limits or admission proof. Native custody independently recaptures
// the same argv/environment/parent/credentials after this preliminary refusal.
func fullEntryDeadline(args, env []string, kind string, now time.Time) (string, time.Time, bool) {
	if now.UnixNano() <= 0 {
		return "", time.Time{}, false
	}
	i := childToolIndex(kind)
	if i < 0 || len(args) != 3 || len(env) != 3 || args[0] != fullInstalledToolPaths[i] || (args[1] != "runtime" && args[1] != "migrator") {
		return "", time.Time{}, false
	}
	values := slices.Clone(env)
	slices.Sort(values)
	if !slices.Equal(values, []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}) {
		return "", time.Time{}, false
	}
	ns, e := strconv.ParseInt(args[2], 10, 64)
	if e != nil || ns <= 0 || strconv.FormatInt(ns, 10) != args[2] {
		return "", time.Time{}, false
	}
	// Preserve this one wall/monotonic correspondence throughout entry and output.
	delta := ns - now.UnixNano()
	if delta <= 0 || delta > int64(5*time.Second) {
		return "", time.Time{}, false
	}
	return args[1], now.Add(time.Duration(delta)), true
}
func fullEntryLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}
func writeFullEntry(ctx context.Context, w io.Writer, data []byte) error {
	if !fullEntryLive(ctx) || w == nil || len(data) == 0 || len(data) > fullCandidateBytes {
		return errClient
	}
	for len(data) > 0 {
		if !fullEntryLive(ctx) {
			return errClient
		}
		n, e := w.Write(data)
		if e != nil || n < 1 || n > len(data) {
			return errClient
		}
		data = data[n:]
	}
	if !fullEntryLive(ctx) {
		return errClient
	}
	return nil
}

// FullOwnerMain is only the fixed private executable body. It does not install,
// admit a native profile or expose a provider/override API. No output is attempted
// until actual original child, worker, packet, source and observer joins return.
func FullOwnerMain() int {
	peer, d, ok := fullEntryDeadline(os.Args, os.Environ(), "owner", time.Now())
	if !ok {
		return 1
	}
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	input, output, e := prepareFullEntryPipes(ctx)
	if e != nil {
		return 1
	}

	result, e := collectNativeFullChild(ctx, peer)
	inputErr := input.Close()
	if e != nil || inputErr != nil || !fullEntryLive(ctx) || len(result.Bytes) == 0 || len(result.Bytes) > fullCandidateBytes {
		_ = output.Close()
		return 1
	}
	if writeFullEntry(ctx, output, result.Bytes) != nil {
		_ = output.Close()
		return 1
	}
	if output.Close() != nil || !fullEntryLive(ctx) {
		return 1
	}
	return 0
}
