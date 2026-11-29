// SPDX-License-Identifier: BSD-3-Clause
// Private qualification fixture; source builds never execute this command.
package main

import (
	"github.com/gonz0w/aervium-core/internal/catalogprocess"
	"os"
)

func main() { os.Exit(catalogprocess.FullControllerMain()) }
