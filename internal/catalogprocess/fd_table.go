// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/binary"
)

const fdTableBytes = 98304
const fdTableRows = 70 // At most 64 real descriptors plus six pseudo-vnodes.

// Detached observations only. In particular, kf_flags does NOT contain
// FD_CLOEXEC. Never close/adopt a descriptor or establish ownership from a row.
type fdTableEntry struct{ fd, kind, flags int32 }
type fdTable struct {
	rows [fdTableRows]fdTableEntry
	n    int
}

func (fdTableEntry) String() string     { return "[descriptor observation redacted]" }
func (v fdTableEntry) GoString() string { return v.String() }
func (fdTable) String() string          { return "[descriptor table redacted]" }
func (v fdTable) GoString() string      { return v.String() }

// Source-derived FreeBSD/amd64 packed kinfo_file ABI: 1392 full bytes,
// kf_path at 368, minimum packed size 376 and eight-byte record alignment.
// Paths, addresses, capability rights and offsets are never retained.
func parseFDTable(b []byte) (fdTable, error) {
	var out fdTable
	if len(b) == 0 || len(b) > fdTableBytes {
		return fdTable{}, errInstalled
	}
	prior, real, pseudo := int32(-1), 0, uint8(0)
	for len(b) != 0 {
		if len(b) < 376 || out.n == fdTableRows {
			return fdTable{}, errInstalled
		}
		n := int(binary.LittleEndian.Uint32(b[:4]))
		if n < 376 || n > 1392 || n > len(b) || n%8 != 0 {
			return fdTable{}, errInstalled
		}
		r := b[:n]
		end := bytes.IndexByte(r[368:], 0)
		if end < 0 || (368+end+1+7)&^7 != n {
			return fdTable{}, errInstalled
		}
		for _, v := range r[368+end+1:] {
			if v != 0 {
				return fdTable{}, errInstalled
			}
		}
		kind, flags := binary.LittleEndian.Uint32(r[4:8]), binary.LittleEndian.Uint32(r[16:20])
		if kind < 1 || kind > 16 || kind == 6 || flags > 0x7fff || binary.LittleEndian.Uint16(r[336:338]) != 1 {
			return fdTable{}, errInstalled
		}
		number := binary.LittleEndian.Uint32(r[8:12])
		var fd int32
		if number <= 2147483647 {
			fd = int32(number)
		} else {
			// Decode only the six admitted negative two's-complement values;
			// never wrap an arbitrary uint32 into a signed descriptor number.
			magnitude := ^number
			if magnitude > 5 {
				return fdTable{}, errInstalled
			}
			fd = -int32(magnitude) - 1
		}
		v := fdTableEntry{fd, int32(kind), int32(flags)}
		if v.fd < 0 {
			if v.fd < -6 || v.kind != 1 || real != 0 || pseudo&(1<<uint(-v.fd-1)) != 0 {
				return fdTable{}, errInstalled
			}
			pseudo |= 1 << uint(-v.fd-1)
		} else {
			if v.fd <= prior || real == 64 {
				return fdTable{}, errInstalled
			}
			prior = v.fd
			real++
		}
		out.rows[out.n] = v
		out.n++
		b = b[n:]
	}
	if real == 0 {
		return fdTable{}, errInstalled
	}
	return out, nil
}

// One actual synchronous callback, no size probe/retry/goroutine/early timeout.
// A canceled call waits for its real return and then rejects its whole result.
func captureFDTable(ctx context.Context, read func([]byte) (int, error)) (fdTable, error) {
	if !inheritedPacketContext(ctx) || read == nil {
		return fdTable{}, errInstalled
	}
	var scratch [fdTableBytes]byte
	defer clear(scratch[:])
	n, e := read(scratch[:])
	if e != nil || n < 1 || n > len(scratch) || !liveContext(ctx) {
		return fdTable{}, errInstalled
	}
	v, e := parseFDTable(scratch[:n])
	if e != nil || !liveContext(ctx) {
		return fdTable{}, errInstalled
	}
	return v, nil
}
