// SPDX-License-Identifier: BSD-3-Clause
// This private database child is source only until installation/native gates
// pass. It exposes no CLI actions, listener, credentials or diagnostic output.
package main

import (
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"os"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	os.Exit(databaseworker.ExitCode(databaseworker.Serve(os.Stdin, os.Stdout)))
}
