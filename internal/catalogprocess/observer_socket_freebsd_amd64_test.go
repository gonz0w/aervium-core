// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"testing"
)

// Compile-only: no native syscall/descriptor/socket acquisition is authorized.
func TestObserverSocketNativeContextRefusesBeforeAcquisition(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if p, e := newNativeObserverSocket(ctx, installedTarget{}); p != nil || e == nil {
			t.Fatal("invalid native socket")
		}
	}
	a := sourceACL{max: 254, count: 3}
	for i, tag := range [3]uint32{1, 4, 0x40} {
		a.entries[i] = sourceACLEntry{tag: tag, id: ^uint32(0), perm: 0x40 | 0x200 | 0x1000 | 0x8000, typ: 0x100}
	}
	a.entries[1].perm |= 0x39
	if !sourceACLAdmit(a, 6) {
		t.Fatal("socket ACL shape")
	}
	for _, bit := range []uint32{2, 4, 0x80, 0x100, 0x400, 0x800, 0x2000, 0x4000} {
		b := a
		b.entries[1].perm |= bit
		if sourceACLAdmit(b, 6) {
			t.Fatal("socket group metadata mutation", bit)
		}
	}
	for _, bit := range []uint32{1, 8, 0x10, 0x20} {
		b := a
		b.entries[1].perm &^= bit
		if sourceACLAdmit(b, 6) {
			t.Fatal("socket required permission missing", bit)
		}
	}
	b := a
	b.entries[2].perm |= 0x10
	if sourceACLAdmit(b, 6) {
		t.Fatal("other socket write")
	}
}
