// SPDX-License-Identifier: BSD-3-Clause
package roleobserver

import (
	"bytes"
	"encoding/binary"
	"github.com/gonz0w/aervium-core/internal/catalogwire"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
)

// Observer-only budgets, before driver prefetch and decoding. These do not
// change the frozen worker's B00/R shapes, bounds or wire state machine.
const RXBytes = 4096
const TXBytes = 2048
const BodyBytes = 1024
const MaxFrames = 64

type boundedConn struct {
	*catalogwire.Transport
	failed          atomic.Bool
	readMu, writeMu sync.Mutex
	rx, tx          int
}

func (c *boundedConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.failed.Load() {
		return 0, errObservation
	}
	if len(b) == 0 {
		return 0, nil
	}
	if c.rx >= RXBytes {
		c.failed.Store(true)
		return 0, errObservation
	}
	if len(b) > RXBytes-c.rx {
		b = b[:RXBytes-c.rx]
	}
	n, e := c.Transport.Read(b)
	c.rx += n
	return n, e
}
func (c *boundedConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.failed.Load() {
		return 0, errObservation
	}
	if len(b) > TXBytes-c.tx {
		c.failed.Store(true)
		return 0, errObservation
	}
	n, e := c.Transport.Write(b)
	c.tx += n
	return n, e
}

// guard forwards only one complete, bounded, observer-specific frame after
// validating its shape. The driver receives no length/count before that check.
type guard struct {
	source                                     io.Reader
	buf                                        [5 + BodyBytes]byte
	start, end, bytes, frames, phase, commands int
	auth, key, description, row, failed        bool
	params                                     map[string]bool
}

func (g *guard) Read(b []byte) (int, error) {
	if g.failed || len(b) == 0 {
		return 0, errObservation
	}
	if g.start == g.end {
		if g.phase == 7 {
			g.failed = true
			return 0, errObservation
		}
		var header [5]byte
		if g.read(header[:]) != nil {
			g.failed = true
			return 0, errObservation
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length < 4 || length > BodyBytes+4 || g.frames >= MaxFrames {
			g.failed = true
			return 0, errObservation
		}
		count := int(length) - 4
		copy(g.buf[:5], header[:])
		if g.read(g.buf[5:5+count]) != nil || !g.frame(header[0], g.buf[5:5+count]) {
			g.failed = true
			return 0, errObservation
		}
		g.frames++
		g.start = 0
		g.end = 5 + count
	}
	n := copy(b, g.buf[g.start:g.end])
	g.start += n
	return n, nil
}
func (g *guard) read(b []byte) error {
	if g.source == nil || len(b) > RXBytes-g.bytes {
		return errObservation
	}
	n, e := io.ReadFull(g.source, b)
	g.bytes += n
	return e
}
func (g *guard) next()          { g.phase++; g.commands = 0 }
func (g *guard) complete() bool { return !g.failed && g.phase == 7 && g.start == g.end }
func (g *guard) frame(kind byte, b []byte) bool {
	if g.phase == 0 {
		switch kind {
		case 'R':
			if g.auth || len(b) != 4 || binary.BigEndian.Uint32(b) != 0 {
				return false
			}
			g.auth = true
			return true
		case 'K':
			if !g.auth || g.key || len(b) != 8 || binary.BigEndian.Uint32(b) == 0 || binary.BigEndian.Uint32(b) > 2147483647 {
				return false
			}
			g.key = true
			return true
		case 'S':
			if !g.auth || len(b) > 256 {
				return false
			}
			parts := bytes.Split(b, []byte{0})
			if len(parts) != 3 || len(parts[0]) == 0 || len(parts[0]) > 64 || len(parts[1]) > 128 || len(parts[2]) != 0 {
				return false
			}
			for _, v := range b {
				if v > 127 {
					return false
				}
			}
			if g.params == nil {
				g.params = make(map[string]bool)
			}
			name := string(parts[0])
			if g.params[name] || len(g.params) >= 16 {
				return false
			}
			if name == "server_version" && string(parts[1]) != "18.6" {
				return false
			}
			g.params[name] = true
			return true
		case 'Z':
			if !g.auth || !g.key || !g.params["server_version"] || len(b) != 1 || b[0] != 'I' {
				return false
			}
			g.next()
			return true
		default:
			return false
		}
	}
	if g.phase == 4 {
		switch kind {
		case 'T':
			if g.description || len(b) != 36 || binary.BigEndian.Uint16(b[:2]) != 1 || !bytes.Equal(b[2:18], []byte("backend_present\x00")) || binary.BigEndian.Uint32(b[24:28]) != 16 || binary.BigEndian.Uint16(b[34:36]) != 0 {
				return false
			}
			g.description = true
			return true
		case 'D':
			if !g.description || g.row || g.commands != 0 || len(b) != 7 || binary.BigEndian.Uint16(b[:2]) != 1 || binary.BigEndian.Uint32(b[2:6]) != 1 || b[6] != 'f' {
				return false
			}
			g.row = true
			return true
		case 'C':
			if !g.description || !g.row || g.commands != 0 || !bytes.Equal(b, []byte("SELECT 1\x00")) {
				return false
			}
			g.commands = 1
			return true
		case 'Z':
			if g.commands != 1 || len(b) != 1 || b[0] != 'T' {
				return false
			}
			g.next()
			return true
		default:
			return false
		}
	}
	tag, want, status := "SET", 2, byte('T')
	if g.phase == 1 {
		status = 'I'
	}
	if g.phase == 2 {
		tag = "BEGIN"
		want = 1
	}
	if g.phase == 6 {
		tag = "ROLLBACK"
		want = 1
		status = 'I'
	}
	if kind == 'C' && g.commands < want && bytes.Equal(b, []byte(tag+"\x00")) {
		g.commands++
		return true
	}
	if kind == 'Z' && g.commands == want && len(b) == 1 && b[0] == status {
		g.next()
		return true
	}
	return false
}
func absenceSQL(pid int64) (string, error) {
	if pid <= 0 || pid > 2147483647 {
		return "", errObservation
	}
	return "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = " + strconv.FormatInt(pid, 10) + "::pg_catalog.int4) AS backend_present;", nil
}

func (c *boundedConn) Err() error {
	if c.failed.Load() {
		return errObservation
	}
	return c.Transport.Err()
}
