// SPDX-License-Identifier: BSD-3-Clause
package roleobserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"github.com/gonz0w/aervium-core/internal/catalogwire"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func envTest(t *testing.T) {
	t.Helper()
	old := os.Environ()
	os.Clearenv()
	for k, v := range map[string]string{"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"} {
		if os.Setenv(k, v) != nil {
			t.Fatal("test environment")
		}
	}
	t.Cleanup(func() {
		os.Clearenv()
		for _, v := range old {
			k, x, _ := strings.Cut(v, "=")
			_ = os.Setenv(k, x)
		}
	})
}

// All server bytes and setup observations are independently encoded here, not
// pgx encoders or the production guard's state/shape definitions.
func frameTest(k byte, b []byte) []byte {
	out := []byte{k}
	out = binary.BigEndian.AppendUint32(out, uint32(4+len(b)))
	return append(out, b...)
}
func controlTest(tag string, n int, status byte) []byte {
	var out []byte
	for i := 0; i < n; i++ {
		out = append(out, frameTest('C', append([]byte(tag), 0))...)
	}
	return append(out, frameTest('Z', []byte{status})...)
}
func startupTest(mode string) []byte {
	if mode == "auth" {
		return frameTest('R', []byte{0, 0, 0, 3})
	}
	out := frameTest('R', []byte{0, 0, 0, 0})
	version := "18.6"
	if mode == "version" {
		version = "18.5"
	}
	out = append(out, frameTest('S', []byte("server_version\x00"+version+"\x00"))...)
	out = append(out, frameTest('S', []byte("client_encoding\x00UTF8\x00"))...)
	out = append(out, frameTest('S', []byte("standard_conforming_strings\x00on\x00"))...)
	out = append(out, frameTest('K', []byte{0, 0, 22, 0, 0, 0, 0, 7})...)
	return append(out, frameTest('Z', []byte{'I'})...)
}
func resultTest(mode string) []byte {
	b := binary.BigEndian.AppendUint16(nil, 1)
	b = append(b, []byte("backend_present\x00")...)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	oid := uint32(16)
	if mode == "oid" {
		oid = 25
	}
	b = binary.BigEndian.AppendUint32(b, oid)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, 0xffffffff)
	format := uint16(0)
	if mode == "format" {
		format = 1
	}
	b = binary.BigEndian.AppendUint16(b, format)
	out := frameTest('T', b)
	if mode == "huge-count" {
		return append(out, frameTest('D', []byte{255, 255})...)
	}
	if mode == "huge-body" {
		return append(out, []byte{'D', 0, 0, 16, 4}...)
	}
	if mode == "missing" {
		return append(out, controlTest("SELECT 0", 1, 'T')...)
	}
	value := byte('f')
	if mode == "present" {
		value = 't'
	}
	row := []byte{0, 1, 0, 0, 0, 1, value}
	if mode == "null" {
		row = []byte{0, 1, 255, 255, 255, 255}
	}
	out = append(out, frameTest('D', row)...)
	if mode == "extra" {
		out = append(out, frameTest('D', row)...)
	}
	return append(out, controlTest("SELECT 1", 1, 'T')...)
}
func serverTest(raw net.Conn, mode string, queries chan<- string, done chan<- error) {
	defer raw.Close()
	var head [4]byte
	_, e := io.ReadFull(raw, head[:])
	if e != nil {
		done <- e
		return
	}
	length := binary.BigEndian.Uint32(head[:])
	if length < 8 || length > 2048 {
		done <- errObservation
		return
	}
	body := make([]byte, int(length)-4)
	if _, e = io.ReadFull(raw, body); e != nil {
		done <- e
		return
	}
	if !bytes.Contains(body, []byte("user\x00postgres\x00")) || !bytes.Contains(body, []byte("database\x00aervium_fixture\x00")) {
		done <- errObservation
		return
	}
	if _, e = raw.Write(startupTest(mode)); e != nil {
		done <- e
		return
	}
	lastMS := int64(5000)
	for step := 0; step < 6; step++ {
		var h [5]byte
		if _, e = io.ReadFull(raw, h[:]); e != nil {
			done <- e
			return
		}
		n := binary.BigEndian.Uint32(h[1:])
		if h[0] != 'Q' || n < 5 || n > 2048 {
			done <- errObservation
			return
		}
		b := make([]byte, int(n)-4)
		if _, e = io.ReadFull(raw, b); e != nil {
			done <- e
			return
		}
		sql := string(b[:len(b)-1])
		if queries != nil {
			queries <- sql
		}
		var reply []byte
		switch step {
		case 0, 2, 4:
			prefix := "SET "
			status := byte('I')
			if step != 0 {
				prefix = "SET LOCAL "
				status = 'T'
			}
			parts := strings.Split(sql, ";")
			if len(parts) != 3 || parts[2] != "" {
				done <- errObservation
				return
			}
			for i, key := range []string{"statement_timeout", "lock_timeout"} {
				v := strings.TrimSpace(parts[i])
				wanted := prefix + key + " = '"
				if !strings.HasPrefix(v, wanted) || !strings.HasSuffix(v, "ms'") {
					done <- errObservation
					return
				}
				text := strings.TrimSuffix(strings.TrimPrefix(v, wanted), "ms'")
				ms, e := strconv.ParseInt(text, 10, 64)
				if e != nil || ms <= 0 || ms > lastMS || strconv.FormatInt(ms, 10) != text {
					done <- errObservation
					return
				}
				lastMS = ms
			}
			reply = controlTest("SET", 2, status)
		case 1:
			if sql != "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;" {
				done <- errObservation
				return
			}
			reply = controlTest("BEGIN", 1, 'T')
		case 3:
			if sql != "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = 4321::pg_catalog.int4) AS backend_present;" {
				done <- errObservation
				return
			}
			reply = resultTest(mode)
		case 5:
			if sql != "ROLLBACK;" {
				done <- errObservation
				return
			}
			if mode == "rollback" {
				reply = controlTest("ROLLBACK", 1, 'T')
			} else {
				reply = controlTest("ROLLBACK", 1, 'I')
				if mode == "trailing" {
					reply = append(reply, frameTest('N', []byte("observer-error-canary"))...)
				}
			}
		}
		if _, e = raw.Write(reply); e != nil {
			done <- e
			return
		}
	}
	var h [5]byte
	_, e = io.ReadFull(raw, h[:])
	if e == nil && h != [5]byte{'X', 0, 0, 0, 4} {
		e = errObservation
	}
	if e == io.EOF {
		e = nil
	}
	done <- e
}
func TestObserverRealDriverFixedQueryAndCleanup(t *testing.T) {
	envTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	client, server := net.Pipe()
	done := make(chan error, 1)
	queries := make(chan string, 8)
	go serverTest(server, "normal", queries, done)
	var out bytes.Buffer
	if e := Observe(ctx, 4321, client, &out); e != nil {
		t.Fatal("observer driver", e)
	}
	if e := <-done; e != nil {
		t.Fatal("server exchange", e)
	}
	expected := "{\"backend_pid\":5632,\"kind\":\"ready\"}\n{\"backend_present\":false,\"kind\":\"absent\"}\n{\"kind\":\"closed\"}\n"
	if out.String() != expected || len(queries) != 6 {
		t.Fatal("bounded output/setup count")
	}
}
func TestObserverRealDriverProtocolRejections(t *testing.T) {
	for _, mode := range []string{"auth", "version", "oid", "format", "huge-count", "huge-body", "missing", "present", "null", "extra", "rollback", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			envTest(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			client, server := net.Pipe()
			done := make(chan error, 1)
			go serverTest(server, mode, nil, done)
			var out bytes.Buffer
			if e := Observe(ctx, 4321, client, &out); e == nil || bytes.Contains(out.Bytes(), []byte("\"kind\":\"closed\"")) {
				t.Fatal("invalid server qualified observer")
			}
			_ = client.Close()
			_ = server.Close()
			<-done
		})
	}
}

type countedConnTest struct {
	net.Conn
	closes     atomic.Int32
	closeError bool
}

func (c *countedConnTest) Close() error {
	c.closes.Add(1)
	e := c.Conn.Close()
	if c.closeError {
		return io.ErrClosedPipe
	}
	return e
}
func TestObserverOwnershipErrorsAndEnvironment(t *testing.T) {
	for _, mode := range []string{"zero-pid", "large-pid", "nil-output", "extra-env", "expired", "close-error"} {
		t.Run(mode, func(t *testing.T) {
			envTest(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			client, server := net.Pipe()
			defer server.Close()
			raw := &countedConnTest{Conn: client}
			pid := int64(4321)
			var output io.Writer = &bytes.Buffer{}
			switch mode {
			case "zero-pid":
				pid = 0
			case "large-pid":
				pid = 2147483648
			case "nil-output":
				output = nil
			case "extra-env":
				_ = os.Setenv("PGPASSWORD", "observer-password-canary")
			case "expired":
				cancel()
			case "close-error":
				raw.closeError = true
				pid = 0
			}
			if Observe(ctx, pid, raw, output) == nil || raw.closes.Load() != 1 {
				t.Fatal("owned partial socket not closed once")
			}
		})
	}
}
func TestObserverGuardExactAndOneOverBudgets(t *testing.T) {
	stream := append(startupTest("normal"), controlTest("SET", 2, 'I')...)
	stream = append(stream, controlTest("BEGIN", 1, 'T')...)
	stream = append(stream, controlTest("SET", 2, 'T')...)
	stream = append(stream, resultTest("normal")...)
	stream = append(stream, controlTest("SET", 2, 'T')...)
	stream = append(stream, controlTest("ROLLBACK", 1, 'I')...)
	g := &guard{source: bytes.NewReader(stream)}
	var out []byte
	var b [1]byte
	for !g.complete() {
		n, e := g.Read(b[:])
		if e != nil {
			t.Fatal("one-byte driver fragments", e)
		}
		out = append(out, b[:n]...)
	}
	if !bytes.Equal(out, stream) {
		t.Fatal("changed wire bytes")
	}
	g = &guard{source: bytes.NewReader(stream), bytes: RXBytes - len(stream)}
	for !g.complete() {
		if _, e := g.Read(b[:]); e != nil {
			t.Fatal("inclusive synthetic lifetime")
		}
	}
	g = &guard{source: bytes.NewReader(stream), bytes: RXBytes - len(stream) + 1}
	for !g.complete() {
		if _, e := g.Read(b[:]); e != nil {
			break
		}
	}
	if g.complete() || !g.failed {
		t.Fatal("one-over lifetime")
	}
	g = &guard{source: bytes.NewReader(stream), frames: MaxFrames}
	if _, e := g.Read(b[:]); e == nil {
		t.Fatal("one-over frames")
	}
}

func TestObserverDeniedDialAndDuplicateFrontend(t *testing.T) {
	for _, mode := range []string{"network", "address", "second-dial", "frontend"} {
		t.Run(mode, func(t *testing.T) {
			envTest(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, server := net.Pipe()
			defer server.Close()
			cfg, c, e := config(ctx, raw)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "frontend" {
				_ = cfg.BuildFrontend(bytes.NewReader(nil), io.Discard)
				f := cfg.BuildFrontend(bytes.NewReader([]byte{1}), io.Discard)
				if _, e = f.Receive(); e == nil {
					t.Fatal("duplicate frontend read admitted")
				}
			} else {
				network, address := "unix", socket
				if mode == "network" {
					network = "tcp"
				}
				if mode == "address" {
					address += "-foreign"
				}
				if mode == "second-dial" {
					if _, e = cfg.DialFunc(ctx, network, address); e != nil {
						t.Fatal(e)
					}
				}
				if _, e = cfg.DialFunc(ctx, network, address); e == nil {
					t.Fatal("denied dial opened")
				}
			}
			first, second := c.close(), c.close()
			if first != errCleanup || second != errCleanup {
				t.Fatal("denied hook history lost")
			}
		})
	}
}
func TestObserverRawExactAndOneOverBudgets(t *testing.T) {
	for _, mode := range []string{"rx", "tx"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			raw, server := net.Pipe()
			defer server.Close()
			transport, e := catalogwire.Wrap(ctx, raw)
			if e != nil {
				t.Fatal(e)
			}
			c := &boundedConn{Transport: transport}
			defer c.Close()
			done := make(chan error, 1)
			if mode == "rx" {
				go func() { _, e := server.Write(make([]byte, RXBytes)); done <- e }()
				if n, e := io.ReadFull(c, make([]byte, RXBytes)); e != nil || n != RXBytes {
					t.Fatal("inclusive RX", n, e)
				}
				if n, e := c.Read(make([]byte, 1)); n != 0 || e == nil {
					t.Fatal("one-over RX")
				}
				if n, e := c.Write([]byte{1}); n != 0 || e == nil {
					t.Fatal("RX failure not terminal")
				}
			} else {
				go func() { _, e := io.ReadFull(server, make([]byte, TXBytes)); done <- e }()
				if n, e := c.Write(make([]byte, TXBytes)); e != nil || n != TXBytes {
					t.Fatal("inclusive TX", n, e)
				}
				if n, e := c.Write([]byte{1}); n != 0 || e == nil {
					t.Fatal("one-over TX")
				}
				if n, e := c.Read(make([]byte, 1)); n != 0 || e == nil {
					t.Fatal("TX failure not terminal")
				}
			}
			if e := <-done; e != nil || c.Err() == nil {
				t.Fatal("raw exchange/history", e)
			}
		})
	}
}

type heldOutputTest struct{ entered, release chan struct{} }

func (w *heldOutputTest) Write(b []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(b), nil
}
func TestObserverHeldOutputCannotReviveCanceledAttempt(t *testing.T) {
	envTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, server := net.Pipe()
	serverDone := make(chan error, 1)
	go serverTest(server, "normal", nil, serverDone)
	out := &heldOutputTest{make(chan struct{}), make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- Observe(ctx, 4321, raw, out) }()
	<-out.entered
	cancel()
	select {
	case <-done:
		t.Fatal("held output lost ownership")
	default:
	}
	close(out.release)
	if <-done == nil {
		t.Fatal("late output revived observation")
	}
	_ = server.Close()
	<-serverDone
}
