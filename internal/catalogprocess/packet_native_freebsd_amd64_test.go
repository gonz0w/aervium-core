// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"fmt"
	"syscall"
	"testing"
	"time"
)

// These compile-time/profile and rejected-construction tests perform NO native
// socket acquisition or admission. Positive kernel/FD/credential tests await a
// reviewed installed test candidate; don't bootstrap its authority with tests.
func TestNativePacketSourceProfileAndRejectedConstruction(t *testing.T) {
	if syscall.CmsgLen(0) != 16 || syscall.CmsgSpace(32) != 48 || syscall.CmsgSpace(88) != 104 || syscall.SizeofCmsghdr != 12 || syscall.SOL_SOCKET != 65535 || syscall.SCM_RIGHTS != 1 || syscall.MSG_EOR != 8 || syscall.MSG_CTRUNC != 32 || syscall.MSG_CMSG_CLOEXEC != 262144 {
		t.Fatal("compiled ABI differs from proposed source profile")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, e := acquireNativePacketPair(ctx); p != nil || e == nil {
		t.Fatal("canceled bound acquired")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if p, e := acquireNativePacketPair(ctx); p != nil || e == nil {
		t.Fatal("renewed bound acquired")
	}
	pair := &nativePacketPair{}
	if endpoint, e := pair.wrap(-1, bridgeIdentity{}); endpoint != nil || e == nil {
		t.Fatal("invalid wrap acquired")
	}
	if pair.closeOriginal(2) == nil {
		t.Fatal("invalid original released")
	}

	pair = &nativePacketPair{}
	if pair.close() != nil {
		t.Fatal("never-acquired cleanup")
	}
	if pair.close() != nil {
		t.Fatal("duplicate never-acquired cleanup")
	}
	if fmt.Sprintf("%#v", pair) != "[native packet pair redacted]" {
		t.Fatal("private records leak")
	}
}
