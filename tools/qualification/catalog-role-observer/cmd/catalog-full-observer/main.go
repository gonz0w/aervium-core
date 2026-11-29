// SPDX-License-Identifier: BSD-3-Clause
// Private disposable qualification entry; never installed/executed by source checks.
package main

import (
	"github.com/gonz0w/aervium-core/internal/catalogprocess"
	"os"
)

func main() { os.Exit(catalogprocess.FullObserverMain()) }
