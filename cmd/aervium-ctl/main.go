// SPDX-License-Identifier: BSD-3-Clause
// aervium-ctl remains disabled until compiled native acceptance is qualified.
package main

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/keycustody"
	"os"
)

func main() {
	b, e := keycustody.RunDurableCommand(context.Background(), os.Args[1:])
	if e != nil {
		out, status := keycustody.DurableCommandFailure(e)
		_, _ = os.Stderr.Write(out)
		os.Exit(status)
	}
	if n, e := os.Stdout.Write(b); e != nil || n != len(b) {
		os.Exit(3)
	}
}
