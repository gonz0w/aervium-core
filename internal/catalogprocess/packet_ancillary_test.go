// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"testing"
)

// Independent native-layout producer; no production serializer/constants used.
func ancillaryTest(kind uint32, data []byte) []byte {
	n := 16 + len(data)
	b := make([]byte, (n+7)&^7)
	binary.LittleEndian.PutUint32(b[:4], uint32(n))
	binary.LittleEndian.PutUint32(b[4:8], 65535)
	binary.LittleEndian.PutUint32(b[8:12], kind)
	copy(b[16:], data)
	return b
}
func credentialsTest(id bridgeIdentity) []byte {
	b := make([]byte, 28+4*len(id.groups))
	for i, v := range []uint32{0, id.pid, id.uid, id.euid, id.gid, id.egid, uint32(len(id.groups))} {
		binary.LittleEndian.PutUint32(b[i*4:], v)
	}
	for i, v := range id.groups {
		binary.LittleEndian.PutUint32(b[28+i*4:], v)
	}
	return ancillaryTest(8, b)
}
func rightsTest(fds ...int) []byte {
	b := make([]byte, 4*len(fds))
	for i, v := range fds {
		binary.LittleEndian.PutUint32(b[i*4:], uint32(v))
	}
	return ancillaryTest(1, b)
}
func TestPacketCredentialsIndependentLayouts(t *testing.T) {
	id := identitiesTest()[1]
	for count := 1; count <= 16; count++ {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			v := id
			v.groups = make([]uint32, count)
			for i := range v.groups {
				v.groups[i] = uint32(1001 + i)
			}
			r := packetAncillary(credentialsTest(v), 8)
			if count < 16 {
				if r.invalid || r.uncertain || !r.identity.same(v) {
					t.Fatal("bounded identity rejected")
				}
			} else if !r.invalid {
				t.Fatal("truncated group inventory admitted")
			}
		})
	}
	// Group order is a complete set; duplicates are rejected.
	v := id
	v.groups = []uint32{1004, 1001, 1003}
	r := packetAncillary(credentialsTest(v), 8)
	if r.invalid || !r.identity.same(id) {
		t.Fatal("kernel group order")
	}
	v.groups = []uint32{1001, 1001}
	if !packetAncillary(credentialsTest(v), 8).invalid {
		t.Fatal("duplicate groups")
	}
}
func TestPacketAncillaryRejectAndVisitAllRights(t *testing.T) {
	good := credentialsTest(identitiesTest()[1])
	for _, mode := range []string{"before", "after", "unknown", "bad-credentials", "bad-padding", "truncated", "close-failure", "mark-failure", "duplicate-fd", "negative-fd", "short-rights"} {
		t.Run(mode, func(t *testing.T) {
			b := append([]byte{}, good...)
			flags := 8
			want := []int{21, 22, 23}
			switch mode {
			case "before":
				b = append(rightsTest(21, 22, 23), b...)
			case "after", "close-failure", "mark-failure":
				b = append(b, rightsTest(21, 22, 23)...)
			case "unknown":
				b = append(b, ancillaryTest(99, []byte{0, 0, 0, 0})...)
				b = append(b, rightsTest(21, 22, 23)...)
			case "bad-credentials":
				b[16] = 1
				b = append(b, rightsTest(21, 22, 23)...)
			case "bad-padding":
				b[12] = 1
				b = append(b, rightsTest(21, 22, 23)...)
			case "truncated":
				b = append(b, rightsTest(21, 22, 23)...)
				flags |= 32
			case "duplicate-fd":
				b = append(b, rightsTest(21, 21, 22, 23)...)
			case "negative-fd":
				b = append(b, rightsTest(-1, 21, 22, 23)...)
			case "short-rights":
				b = append(b, ancillaryTest(1, []byte{21, 0, 0, 0, 99})...)
				want = []int{21}
			}
			r := packetAncillary(b, flags)
			var marked, closed []int
			r.discard(func(fd int) error {
				marked = append(marked, fd)
				if mode == "mark-failure" && fd == 22 {
					return errCleanup
				}
				return nil
			}, func(fd int) error {
				closed = append(closed, fd)
				if mode == "close-failure" && fd == 22 {
					return errCleanup
				}
				return nil
			})
			if !r.invalid || !reflect.DeepEqual(marked, want) || !reflect.DeepEqual(closed, want) {
				t.Fatal("skipped or duplicate descriptor cleanup", r, marked, closed)
			}
			if (mode == "truncated" || mode == "close-failure" || mode == "mark-failure" || mode == "duplicate-fd" || mode == "negative-fd" || mode == "short-rights") && !r.uncertain {
				t.Fatal("lost uncertainty")
			}
		})
	}
}
func TestPacketAncillaryMalformedAndScratchBounds(t *testing.T) {
	good := credentialsTest(identitiesTest()[1])
	for _, mode := range []string{"missing", "duplicate", "legacy", "foreign-level", "header-short", "len-short", "len-over", "tail", "header-padding", "body-version", "body-count", "body-size", "body-id", "body-primary", "body-duplicate", "scratch-over", "padding", "credentials-after-unknown"} {
		t.Run(mode, func(t *testing.T) {
			b := append([]byte{}, good...)
			switch mode {
			case "missing":
				b = nil
			case "duplicate":
				b = append(b, good...)
			case "legacy":
				binary.LittleEndian.PutUint32(b[8:], 3)
			case "foreign-level":
				binary.LittleEndian.PutUint32(b[4:], 1)
			case "header-short":
				b = b[:12]
			case "len-short":
				binary.LittleEndian.PutUint32(b, 12)
			case "len-over":
				binary.LittleEndian.PutUint32(b, 513)
			case "tail":
				b = append(b, 1)
			case "header-padding":
				b[12] = 1
			case "body-version":
				b[16] = 1
			case "body-count":
				binary.LittleEndian.PutUint32(b[40:], 16)
			case "body-size":
				binary.LittleEndian.PutUint32(b, 55)
			case "body-id":
				binary.LittleEndian.PutUint32(b[20:], 0)
			case "body-primary":
				binary.LittleEndian.PutUint32(b[32:], 555)
			case "body-duplicate":
				copy(b[48:52], b[44:48])
			case "scratch-over":
				b = make([]byte, 513)
			case "padding":
				b = credentialsTest(bridgeIdentity{pid: 1, uid: 2, euid: 2, gid: 2, egid: 2, groups: []uint32{2, 3}})
				b[len(b)-1] = 1
			case "credentials-after-unknown":
				b = append(ancillaryTest(99, nil), b...)
			}
			if !packetAncillary(b, 8).invalid {
				t.Fatal("malformed record admitted")
			}
		})
	}
	// Exactly 512 ancillary bytes with 124 identifiable descriptor slots. This
	// intentionally lacks credentials and rejects, but accounts every FD.
	var fds []int
	for i := 0; i < 124; i++ {
		fds = append(fds, 100+i)
	}
	r := packetAncillary(rightsTest(fds...), 8)
	if !r.invalid || r.uncertain || r.rightsCount != 124 {
		t.Fatal("exact scratch cleanup bound")
	}
}
func TestPacketAncillaryRedacts(t *testing.T) {
	r := packetAncillary(rightsTest(1234567), 8)
	if fmt.Sprintf("%+v", r) != "[packet ancillary redacted]" || fmt.Sprintf("%#v", r) != "[packet ancillary redacted]" {
		t.Fatal("private fd leak")
	}
}

func TestPacketNativePollAndReturnedInputFlags(t *testing.T) {
	for _, v := range []struct {
		n, c           int
		wait, complete bool
	}{{-1, 0, true, false}, {0, 0, true, false}, {1, 0, true, true}, {-1, 48, true, true}, {-1, -1, true, true}, {-2, 0, true, true}, {-1, 0, false, true}, {0, 0, false, true}} {
		if packetPollComplete(v.n, v.c, v.wait) != v.complete {
			t.Fatal("negative syscall return treated as progress or partial progress discarded")
		}
	}
	for _, v := range []struct {
		flags  int
		failed bool
		out    int
		valid  bool
	}{{262144 | 8, false, 8, true}, {262144, false, 0, true}, {262144 | 8 | 32, false, 8 | 32, true}, {262144 | 8 | 256, false, 8 | 256, true}, {8, false, 8, false}, {0, false, 0, false}, {0, true, 0, true}, {262144 | 32, true, 32, true}} {
		n, e := packetReceivedFlags(v.flags, v.failed)
		if n != v.out || (e == nil) != v.valid {
			t.Fatal("input hint normalization broadened flags or admitted missing hint")
		}
	}
}
