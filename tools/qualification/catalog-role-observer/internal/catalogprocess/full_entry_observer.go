// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"os"
	"time"
)

// FullObserverMain has no caller PID/route/driver override. The original held
// parent supplies its workload PID only over the authenticated fd3 packet after
// worker joins. The fixed native driver result is delivered after all joins.
func FullObserverMain() int {
	peer, d, ok := fullEntryDeadline(os.Args, os.Environ(), "observer", time.Now())
	if !ok {
		return 1
	}
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	input, output, e := prepareFullEntryPipes(ctx)
	if e != nil {
		return 1
	}

	result, e := collectNativeFullChildObserver(ctx, peer)
	inputErr := input.Close()
	if e != nil || inputErr != nil || !fullEntryLive(ctx) || len(result.bytes) == 0 || len(result.bytes) > 1536 {
		_ = output.Close()
		return 1
	}
	if writeFullEntry(ctx, output, result.bytes) != nil {
		_ = output.Close()
		return 1
	}
	if output.Close() != nil || !fullEntryLive(ctx) {
		return 1
	}
	return 0
}
