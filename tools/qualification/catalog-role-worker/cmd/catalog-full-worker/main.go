// SPDX-License-Identifier: BSD-3-Clause

// This is a private disposable FULL fixture worker, not an operator or product CLI.
package main

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/rolebackend"
	"os"
	"strconv"
	"syscall"
	"time"
)

func main() { os.Exit(execute()) }
func execute() int {
	if len(os.Args) != 3 || os.Geteuid() == 0 {
		return 1
	}
	peer := os.Args[1]
	if peer != "aervium_runtime" && peer != "aervium_migrator" {
		return 1
	}
	n, err := strconv.ParseInt(os.Args[2], 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != os.Args[2] {
		return 1
	}
	deadline := time.Unix(0, n)
	if time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		return 1
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	// These are this worker's fixed stdin/stdout pipe descriptors. They are not
	// arbitrary paths. Rewrap only after nonblocking mode so Go can enforce the
	// original absolute pipe deadlines; failure rejects before parsing/dialing.
	for _, fd := range []int{0, 1} {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO || syscall.SetNonblock(fd, true) != nil {
			return 1
		}
	}
	input := os.NewFile(0, "worker-stdin")
	output := os.NewFile(1, "worker-stdout")
	if input == nil || output == nil {
		return 1
	}
	if input.SetReadDeadline(deadline) != nil || output.SetWriteDeadline(deadline) != nil {
		return 1
	}
	if rolebackend.RunFull(ctx, peer, input, output) != nil {
		return 1
	}
	return 0
}
