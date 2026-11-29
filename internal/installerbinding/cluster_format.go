// SPDX-License-Identifier: BSD-3-Clause
package installerbinding

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"math"
	"strconv"
	"strings"
)

// This is the REL_18_6 FreeBSD/amd64 disk format, not a portable C struct
// decoder. Sources (all pinned to the same upstream release):
// https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_control.h
// https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/catversion.h
// https://github.com/postgres/postgres/blob/REL_18_6/src/include/access/transam.h
// https://github.com/postgres/postgres/blob/REL_18_6/src/include/pgtime.h
// CheckPoint occupies 88 bytes; ControlFileData.checkPointCopy begins at 40,
// maxAlign at 204, floatFormat at 208, default_char_signedness at 256 and
// mock_authentication_nonce at 257. Its CRC is at 292; sizeof is 296. These
// offsets use the target's 1-byte bool, 4-byte int and 8-byte int64/double
// alignment. No Go memory layout or current host byte order is used to decode.
const (
	pgControlBytes       = 8192
	pgControlStructBytes = 296
	pgControlCRCOffset   = 292
	pgControlVersion     = 1800
	pgCatalogVersion     = 202506291
	// AddToDataDirLockFile uses a BLCKSZ buffer and leaves room for NUL:
	// https://github.com/postgres/postgres/blob/REL_18_6/src/backend/utils/init/miscinit.c
	maxPostmasterPIDBytes = 8191
)

type clusterControl struct {
	systemIdentifier uint64
}

// parseClusterControl checks the version/layout/header and CRC of a complete
// supplied physical image and returns only its stable system identifier. Only
// maxAlign=8 and the float-format marker are selected compatibility markers here;
// block/WAL/segment/name/index/TOAST/LO/pass-by-value/checksum and other backend
// compatibility still require the separately admitted native build profile.
// The caller must retain/admit and re-read its native source; no custody or
// complete installation compatibility follows from this metadata result.
// Checkpoint, recovery, timestamp, nonce and settings bytes are covered by CRC
// but are not frozen as an immutable content hash or returned as identity.
func parseClusterControl(b []byte) (clusterControl, error) {
	if len(b) != pgControlBytes {
		return clusterControl{}, ErrBinding
	}
	le := binary.LittleEndian
	id := le.Uint64(b[:8])
	if id == 0 || le.Uint32(b[8:12]) != pgControlVersion || le.Uint32(b[12:16]) != pgCatalogVersion ||
		le.Uint32(b[204:208]) != 8 || le.Uint64(b[208:216]) != math.Float64bits(1234567.0) {
		return clusterControl{}, ErrBinding
	}
	// DBState and C bool encodings must belong to this format, without pinning
	// any particular valid mutable state or setting.
	if le.Uint32(b[16:20]) > 6 {
		return clusterControl{}, ErrBinding
	}
	for _, off := range [...]int{56, 168, 176, 200, 248, 256} {
		if b[off] > 1 {
			return clusterControl{}, ErrBinding
		}
	}
	// Upstream get_controlfile/update_controlfile CRCs exactly the prefix
	// preceding crc, including C padding. The physical-file tail is zeroed:
	// https://github.com/postgres/postgres/blob/REL_18_6/src/common/controldata_utils.c
	if crc32.Checksum(b[:pgControlCRCOffset], crc32.MakeTable(crc32.Castagnoli)) != le.Uint32(b[pgControlCRCOffset:pgControlStructBytes]) {
		return clusterControl{}, ErrBinding
	}
	for _, c := range b[pgControlStructBytes:] {
		if c != 0 {
			return clusterControl{}, ErrBinding
		}
	}
	return clusterControl{systemIdentifier: id}, nil
}

type postmasterPID struct {
	pid       uint32
	startTime uint64 // PostgreSQL MyStartTime; NOT the kernel process start identity.
}

// parsePostmasterPID admits only a complete ready eight-line pidfile under the
// current fixed route. PID/MyStartTime are metadata, never liveness, listener
// ownership, permission to signal/Wait, or proof of loaded authentication files.
// In particular MyStartTime must not be equated with kern.proc's start time or
// SQL's separately captured PgStartTime. No installation file is opened here.
// https://github.com/postgres/postgres/blob/REL_18_6/src/include/utils/pidfile.h
// https://github.com/postgres/postgres/blob/REL_18_6/src/backend/utils/init/miscinit.c
// https://github.com/postgres/postgres/blob/REL_18_6/src/backend/postmaster/postmaster.c
func (p *Plan) parsePostmasterPID(b []byte) (postmasterPID, error) {
	r, err := p.Route()
	if err != nil || len(b) == 0 || len(b) > maxPostmasterPIDBytes || b[len(b)-1] != '\n' || bytes.Count(b, []byte{'\n'}) != 8 {
		return postmasterPID{}, ErrBinding
	}
	for _, c := range b {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return postmasterPID{}, ErrBinding
		}
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	pid, pidOK := clusterDecimal(lines[0], math.MaxInt32)
	start, startOK := clusterDecimal(lines[2], math.MaxInt64)
	if !pidOK || pid == 0 || pid > math.MaxInt32 || !startOK || start == 0 || lines[1] != r.DataDirectory ||
		lines[3] != strconv.FormatUint(uint64(r.Port), 10) || lines[4] != p.values.Database.SocketDir || lines[7] != "ready   " ||
		!postmasterSharedMemory(lines[6]) {
		return postmasterPID{}, ErrBinding
	}
	// Line 6 is the first successful listen_addresses token, not necessarily
	// an IP literal (postmaster.c writes curhost). Its already-bounded printable
	// bytes are ignored: neither empty nor nonempty proves network containment.
	return postmasterPID{pid: uint32(pid), startTime: start}, nil
}

func clusterDecimal(s string, max uint64) (uint64, bool) {
	if len(s) == 0 || len(s) > 20 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for i := range s {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && n <= max
}

func postmasterSharedMemory(s string) bool {
	// FreeBSD uses the SysV implementation. InternalIpcMemoryCreate emits
	// exactly two unsigned-long decimals, each space-padded to width 9:
	// https://github.com/postgres/postgres/blob/REL_18_6/src/backend/port/sysv_shmem.c
	// They are syntax only; this parser never attaches/removes shared memory.
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return false
	}
	for _, field := range fields {
		if _, ok := clusterDecimal(field, math.MaxUint64); !ok {
			return false
		}
	}
	pad := func(s string) string {
		if len(s) < 9 {
			return strings.Repeat(" ", 9-len(s)) + s
		}
		return s
	}
	return s == pad(fields[0])+" "+pad(fields[1])
}
