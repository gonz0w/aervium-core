// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

// Bit-at-a-time Castagnoli oracle, independent of production's table-based
// hash/crc32 implementation. It includes the init/final complement used by
// REL_18_6 port/pg_crc32c.h and the little-endian target's stored checksum.
func clusterFormatTestCRC(b []byte) uint32 {
	crc := uint32(0xffffffff)
	for _, c := range b {
		crc ^= uint32(c)
		for range 8 {
			if crc&1 != 0 {
				crc = crc>>1 ^ 0x82f63b78
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

func clusterFormatTestControl() []byte {
	// Literal offsets keep this encoder independent of production constants.
	// This is an identity-format vector, not a compatible installation image:
	// TOAST/LO and other deferred compatibility settings intentionally stay zero.
	b := make([]byte, 8192)
	le := binary.LittleEndian
	le.PutUint64(b[0:8], 0x0102030405060708)
	le.PutUint32(b[8:12], 1800)
	le.PutUint32(b[12:16], 202506291)
	le.PutUint32(b[16:20], 6)
	le.PutUint64(b[24:32], 1700000000)
	le.PutUint64(b[32:40], 0x2000030)
	le.PutUint64(b[40:48], 0x2000028)
	b[56] = 1
	le.PutUint32(b[204:208], 8)
	le.PutUint64(b[208:216], 0x4132d68700000000) // IEEE binary64 1234567.0
	le.PutUint32(b[216:220], 8192)
	le.PutUint32(b[220:224], 131072)
	le.PutUint32(b[224:228], 8192)
	le.PutUint32(b[228:232], 16777216)
	le.PutUint32(b[232:236], 64)
	le.PutUint32(b[236:240], 32)
	b[248], b[256] = 1, 1
	for i := 257; i < 289; i++ {
		b[i] = byte(i)
	}
	le.PutUint32(b[292:296], clusterFormatTestCRC(b[:292]))
	return b
}

func TestClusterFormatPureControlIdentityAndCRC(t *testing.T) {
	if got := clusterFormatTestCRC([]byte("123456789")); got != 0xe3069283 {
		t.Fatal("independent CRC32C check vector failed")
	}
	b := clusterFormatTestControl()
	original := bytes.Clone(b)
	got, err := parseClusterControl(b)
	if err != nil || got.systemIdentifier != 0x0102030405060708 || !bytes.Equal(b, original) {
		t.Fatal("valid source-derived image refused or input changed")
	}
	// Every byte of the exact CRC prefix (including padding and the final
	// nonce byte), plus every stored CRC byte, participates in admission.
	for off := 0; off < 296; off++ {
		changed := bytes.Clone(b)
		changed[off] ^= 0x80
		if v, err := parseClusterControl(changed); err != ErrBinding || v != (clusterControl{}) {
			t.Fatalf("corruption admitted at offset %d", off)
		}
	}
	for _, off := range []int{296, 4096, 8191} {
		changed := bytes.Clone(b)
		changed[off] = 1
		if v, err := parseClusterControl(changed); err != ErrBinding || v != (clusterControl{}) {
			t.Fatalf("nonzero physical padding admitted at offset %d", off)
		}
	}
}

func TestClusterFormatPureControlRefusal(t *testing.T) {
	tests := []struct {
		name string
		edit func([]byte) []byte
	}{
		{"nil", func([]byte) []byte { return nil }},
		{"empty", func([]byte) []byte { return []byte{} }},
		{"short", func(b []byte) []byte { return b[:8191] }},
		{"long", func(b []byte) []byte { return append(b, 0) }},
		{"zero-id", func(b []byte) []byte { clear(b[:8]); return b }},
		{"control-version", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[8:12], 1700); return b }},
		{"catalog-version", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[12:16], 202506292); return b }},
		{"big-endian", func(b []byte) []byte { binary.BigEndian.PutUint32(b[8:12], 1800); return b }},
		{"alignment", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[204:208], 4); return b }},
		{"float-format", func(b []byte) []byte {
			binary.LittleEndian.PutUint64(b[208:216], math.Float64bits(1234567.5))
			return b
		}},
		{"unknown-state", func(b []byte) []byte { binary.LittleEndian.PutUint32(b[16:20], 7); return b }},
	}
	for _, off := range []int{56, 168, 176, 200, 248, 256} {
		tests = append(tests, struct {
			name string
			edit func([]byte) []byte
		}{fmt.Sprintf("boolean-%d", off), func(b []byte) []byte { b[off] = 2; return b }})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := tt.edit(clusterFormatTestControl())
			if len(b) >= 296 {
				// Bad identity/format must refuse even with a matching CRC.
				binary.LittleEndian.PutUint32(b[292:296], clusterFormatTestCRC(b[:292]))
			}
			if got, err := parseClusterControl(b); err != ErrBinding || got != (clusterControl{}) {
				t.Fatal("malformed control image admitted")
			}
		})
	}
	for _, end := range []int{288, 289, 291, 296, 8192} {
		b := clusterFormatTestControl()
		binary.LittleEndian.PutUint32(b[292:296], clusterFormatTestCRC(b[:end]))
		if _, err := parseClusterControl(b); err != ErrBinding {
			t.Fatalf("wrong CRC coverage %d admitted", end)
		}
	}
}

func TestClusterFormatPureControlMutableCheckpoint(t *testing.T) {
	b := clusterFormatTestControl()
	want, err := parseClusterControl(b)
	if err != nil {
		t.Fatal(err)
	}
	// Change the entire checkpoint and other mutable areas, retaining only
	// the format's boolean encodings. No content hash becomes cluster identity.
	for off := 20; off < 204; off++ {
		b[off] = byte(off*13 + 7)
	}
	for _, off := range []int{56, 168, 176, 200} {
		b[off] = 0
	}
	for state := uint32(0); state <= 6; state++ {
		binary.LittleEndian.PutUint32(b[16:20], state)
		binary.LittleEndian.PutUint32(b[292:296], clusterFormatTestCRC(b[:292]))
		if got, err := parseClusterControl(b); err != nil || got != want {
			t.Fatal("valid changed checkpoint was frozen")
		}
	}
	binary.LittleEndian.PutUint64(b[:8], math.MaxUint64)
	binary.LittleEndian.PutUint32(b[292:296], clusterFormatTestCRC(b[:292]))
	if got, err := parseClusterControl(b); err != nil || got.systemIdentifier != math.MaxUint64 {
		t.Fatal("nonzero unsigned system identifier was narrowed")
	}
}

func clusterFormatTestPlan() *Plan {
	return &Plan{valid: true, values: durableconfig.Values{Database: durableconfig.Database{
		DataDir: "/var/db/aervium-pg", SocketDir: "/var/run/aervium-pg", Port: 55432,
	}}}
}

func clusterFormatTestPID() []string {
	return []string{"49152", "/var/db/aervium-pg", "1700000000", "55432", "/var/run/aervium-pg", "", "  1234567         0", "ready   "}
}

func clusterFormatTestPIDBytes(lines []string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestClusterFormatPurePostmasterIdentity(t *testing.T) {
	p := clusterFormatTestPlan()
	for _, listen := range []string{"", "localhost", "*", "127.0.0.1", "::1"} {
		lines := clusterFormatTestPID()
		lines[5] = listen
		b := clusterFormatTestPIDBytes(lines)
		original := bytes.Clone(b)
		got, err := p.parsePostmasterPID(b)
		if err != nil || got != (postmasterPID{pid: 49152, startTime: 1700000000}) || !bytes.Equal(b, original) {
			t.Fatal("complete ready metadata refused or input changed")
		}
	}
	lines := clusterFormatTestPID()
	lines[0], lines[2] = "2147483647", "9223372036854775807"
	lines[6] = "18446744073709551615 18446744073709551615"
	got, err := p.parsePostmasterPID(clusterFormatTestPIDBytes(lines))
	if err != nil || got.pid != math.MaxInt32 || got.startTime != math.MaxInt64 {
		t.Fatal("source integer boundary refused")
	}
	// Metadata from another admission epoch is returned, never silently
	// compared with SQL or kernel timestamps by this byte-only parser.
	lines[0], lines[2] = "1", "1"
	if got, err := p.parsePostmasterPID(clusterFormatTestPIDBytes(lines)); err != nil || got != (postmasterPID{pid: 1, startTime: 1}) {
		t.Fatal("parser manufactured a process-start comparison")
	}
}

func TestClusterFormatPurePostmasterRefusal(t *testing.T) {
	p := clusterFormatTestPlan()
	tests := []struct {
		name  string
		index int
		value string
	}{
		{"pid-zero", 0, "0"}, {"pid-negative", 0, "-49152"}, {"pid-plus", 0, "+49152"}, {"pid-leading-zero", 0, "049152"},
		{"pid-overflow", 0, "2147483648"}, {"pid-space", 0, "49152 "}, {"pid-huge", 0, strings.Repeat("9", 21)},
		{"foreign-data", 1, "/var/db/foreign"}, {"data-suffix", 1, "/var/db/aervium-pg/"},
		{"start-zero", 2, "0"}, {"start-negative", 2, "-1"}, {"start-fraction", 2, "1700000000.0"},
		{"start-overflow", 2, "9223372036854775808"}, {"start-leading-zero", 2, "01700000000"},
		{"foreign-port", 3, "5432"}, {"port-zero", 3, "0"}, {"port-leading-zero", 3, "055432"},
		{"foreign-socket", 4, "/tmp"}, {"socket-empty", 4, ""}, {"socket-list", 4, "/var/run/aervium-pg,/tmp"},
		{"listen-control", 5, "host\tname"}, {"listen-NUL", 5, "localhost\x00"}, {"listen-CR", 5, "localhost\r"}, {"listen-non-ASCII", 5, "höst"},
		{"shmem-missing", 6, ""}, {"shmem-unpadded", 6, "1234567 0"}, {"shmem-extra", 6, "  1234567         0 0"},
		{"shmem-plus", 6, " +1234567         0"}, {"shmem-leading-zero", 6, " 01234567         0"},
		{"shmem-overflow", 6, "18446744073709551616         0"}, {"shmem-tab", 6, "  1234567\t        0"},
		{"starting", 7, "starting"}, {"stopping", 7, "stopping"}, {"standby", 7, "standby "},
		{"unpadded-ready", 7, "ready"}, {"extra-ready-space", 7, "ready    "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := clusterFormatTestPID()
			lines[tt.index] = tt.value
			if got, err := p.parsePostmasterPID(clusterFormatTestPIDBytes(lines)); err != ErrBinding || got != (postmasterPID{}) {
				t.Fatal("malformed/foreign pidfile admitted")
			}
		})
	}
	good := clusterFormatTestPIDBytes(clusterFormatTestPID())
	for _, b := range [][]byte{nil, {}, good[:len(good)-1], append(bytes.Clone(good), '\n'), append(bytes.Clone(good), 'x'), clusterFormatTestPIDBytes(clusterFormatTestPID()[:7])} {
		if got, err := p.parsePostmasterPID(b); err != ErrBinding || got != (postmasterPID{}) {
			t.Fatal("incomplete/trailing pidfile admitted")
		}
	}
	for _, absent := range []*Plan{nil, {}} {
		if got, err := absent.parsePostmasterPID(good); err != ErrBinding || got != (postmasterPID{}) {
			t.Fatal("missing plan admitted")
		}
	}
}

func TestClusterFormatPurePostmasterCompleteBound(t *testing.T) {
	p := clusterFormatTestPlan()
	lines := clusterFormatTestPID()
	base := len(clusterFormatTestPIDBytes(lines))
	// Only line 6 is ignored metadata. Fill exactly the source-derived cap to
	// demonstrate the complete-image bound, then refuse one additional byte.
	lines[5] = strings.Repeat("h", 8191-base)
	b := clusterFormatTestPIDBytes(lines)
	if len(b) != 8191 {
		t.Fatal("bad synthetic byte bound")
	}
	if _, err := p.parsePostmasterPID(b); err != nil {
		t.Fatal("bounded complete pidfile refused")
	}
	lines[5] += "h"
	if got, err := p.parsePostmasterPID(clusterFormatTestPIDBytes(lines)); err != ErrBinding || got != (postmasterPID{}) {
		t.Fatal("oversized pidfile admitted")
	}
}
