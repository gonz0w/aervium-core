//go:build freebsd && amd64

// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"os"
	"syscall"
)

// Fixed inherited stdio and fd3 only. The qualified descriptor inventory remains
// a separate native obligation; no observed row becomes permission to close an
// arbitrary descriptor. Mark fd3 CLOEXEC before wrappers or descendant creation.
func prepareFullEntryPipes(ctx context.Context) (*os.File, *os.File, error) {
	if !fullEntryLive(ctx) {
		return nil, nil, errClient
	}
	if packetMarkFD(3) != nil {
		return nil, nil, errClient
	}
	d, _ := ctx.Deadline()
	for _, fd := range []int{0, 1, 2} {
		if !fullEntryLive(ctx) {
			return nil, nil, errClient
		}
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO || syscall.SetNonblock(fd, true) != nil || packetMarkFD(fd) != nil || !fullEntryLive(ctx) {
			return nil, nil, errClient
		}
	}
	input, output := os.NewFile(0, "full-entry-stdin"), os.NewFile(1, "full-entry-stdout")
	if input == nil || output == nil {
		return nil, nil, errClient
	}
	if input.SetReadDeadline(d) != nil || output.SetWriteDeadline(d) != nil || !fullEntryLive(ctx) {
		return nil, nil, errClient
	}
	// Root already closed its sole stdin writer; extra bytes refuse before native
	// source acquisition or any worker/observer opening. Never manufacture EOF.
	var b [1]byte
	n, e := input.Read(b[:])
	if n != 0 || e != io.EOF || !fullEntryLive(ctx) {
		return nil, nil, errClient
	}
	return input, output, nil
}
