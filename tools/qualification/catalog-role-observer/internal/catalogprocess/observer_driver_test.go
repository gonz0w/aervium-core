// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"encoding/binary"
	"github.com/gonz0w/aervium-core/internal/roleobserver"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Independent fake PostgreSQL server for the actual driver's subprocess lane.
// It does not establish HBA/OS-peer/server authority or real SQL execution.
func driverServerTest(c net.Conn, mode string, done chan<- struct{}) {
	defer close(done)
	defer c.Close()
	frame := func(k byte, b []byte) []byte {
		o := []byte{k}
		o = binary.BigEndian.AppendUint32(o, uint32(len(b)+4))
		return append(o, b...)
	}
	tag := func(v string, n int, status byte) []byte {
		var o []byte
		for i := 0; i < n; i++ {
			o = append(o, frame('C', append([]byte(v), 0))...)
		}
		return append(o, frame('Z', []byte{status})...)
	}
	var h [4]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		return
	}
	n := binary.BigEndian.Uint32(h[:])
	if n < 8 || n > 2048 {
		return
	}
	b := make([]byte, int(n)-4)
	if _, e := io.ReadFull(c, b); e != nil {
		return
	}
	start := frame('R', []byte{0, 0, 0, 0})
	start = append(start, frame('S', []byte("server_version\x0018.6\x00"))...)
	start = append(start, frame('S', []byte("standard_conforming_strings\x00on\x00"))...)
	start = append(start, frame('S', []byte("client_encoding\x00UTF8\x00"))...)
	start = append(start, frame('K', []byte{0, 0, 22, 0, 0, 0, 0, 0})...)
	start = append(start, frame('Z', []byte{'I'})...)
	if _, e := c.Write(start); e != nil {
		return
	}
	for step := 0; step < 6; step++ {
		var head [5]byte
		if _, e := io.ReadFull(c, head[:]); e != nil {
			return
		}
		length := binary.BigEndian.Uint32(head[1:])
		if head[0] != 'Q' || length < 5 || length > 2048 {
			return
		}
		b := make([]byte, int(length)-4)
		if _, e := io.ReadFull(c, b); e != nil {
			return
		}
		sql := string(b[:len(b)-1])
		var out []byte
		switch step {
		case 0:
			if !strings.HasPrefix(sql, "SET statement_timeout") {
				return
			}
			out = tag("SET", 2, 'I')
		case 1:
			if sql != "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;" {
				return
			}
			out = tag("BEGIN", 1, 'T')
		case 2, 4:
			if !strings.HasPrefix(sql, "SET LOCAL statement_timeout") {
				return
			}
			out = tag("SET", 2, 'T')
		case 3:
			if sql != "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = 4321::pg_catalog.int4) AS backend_present;" {
				return
			}
			d := []byte{0, 1}
			d = append(d, []byte("backend_present\x00")...)
			d = append(d, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 1, 255, 255, 255, 255, 0, 0}...)
			out = frame('T', d)
			v := byte('f')
			if mode == "present" {
				v = 't'
			}
			out = append(out, frame('D', []byte{0, 1, 0, 0, 0, 1, v})...)
			out = append(out, tag("SELECT 1", 1, 'T')...)
		case 5:
			if sql != "ROLLBACK;" {
				return
			}
			out = tag("ROLLBACK", 1, 'I')
		}
		if _, e := c.Write(out); e != nil {
			return
		}
	}
	var x [5]byte
	_, _ = io.ReadFull(c, x[:])
}
func TestDriverObserverChild(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "private-driver-observer" {
		return
	}
	mode := os.Args[len(os.Args)-3]
	pid, e := strconv.ParseInt(os.Args[len(os.Args)-2], 10, 32)
	if e != nil {
		os.Exit(1)
	}
	ns, e := strconv.ParseInt(os.Args[len(os.Args)-1], 10, 64)
	if e != nil {
		os.Exit(1)
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, ns))
	defer cancel()
	var input [1]byte
	if n, e := os.Stdin.Read(input[:]); n != 0 || e != io.EOF {
		os.Exit(1)
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go driverServerTest(server, mode, done)
	e = roleobserver.Observe(ctx, pid, client, os.Stdout)
	_ = server.Close()
	<-done
	if e != nil {
		os.Exit(1)
	}
	os.Exit(0)
}
func TestFixtureObserverDriverBothPeersAndFailure(t *testing.T) {
	for _, mode := range []string{"normal", "present"} {
		t.Run(mode, func(t *testing.T) {
			h := fixtureHooksTest(t)
			path, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			h.observer = func(ctx context.Context, _ string, pid int64) (hooks, error) {
				d, _ := ctx.Deadline()
				return defaults(func() (*exec.Cmd, error) {
					c := exec.Command(path, "-test.run=^TestDriverObserverChild$", "--", "private-driver-observer", mode, strconv.FormatInt(pid, 10), strconv.FormatInt(d.UnixNano(), 10))
					c.Dir = "/"
					c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
					return c, nil
				}), nil
			}
			f := hostFixtureTest(t, h)
			for _, peer := range []string{"aervium_runtime", "aervium_migrator"} {
				r, e := f.collect(f.ctx, peer)
				if mode == "present" {
					if e == nil || len(r.Bytes) != 0 {
						t.Fatal("real-driver true result admitted")
					}
					if _, e = f.finish(); e != errCleanup {
						t.Fatal("failed driver fixture")
					}
					return
				}
				candidateTest(t, r, e)
			}
			if _, e = f.finish(); e != nil {
				t.Fatal("complete driver fixture", e)
			}
		})
	}
}
