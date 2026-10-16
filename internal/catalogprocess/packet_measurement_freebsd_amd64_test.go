// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

const packetMeasurementOutput = "{\"cases\":[\"ABI\",\"LIMITS\",\"TRUNCATION\",\"EMPTY_EOF\",\"RIGHTS\",\"CANCEL\"],\"kind\":\"packet_primitives\",\"version\":1}\nPASS\n"

// Unexecuted candidate until its exact binary/source/plan is reviewed. This is
// single-process primitive measurement, NOT installed child/parent/FD3/15–16
// groups/fork/concurrent-exec, PG/SQL/controller/fixture or release qualification.
func TestNativePacketMeasurement(t *testing.T) {
	if !packetMeasurementRequested(os.Args) {
		t.Skip("separately reviewed exact manual packet measurement only")
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Fatal("measurement root IDs")
	}
	if !packetMeasurementEnvironment(os.Environ()) {
		t.Fatal("measurement environment")
	}
	if cwd, e := os.Getwd(); e != nil || cwd != "/" {
		t.Fatal("measurement directory")
	}
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || release != "15.1-RELEASE-p5" {
		t.Fatal("measurement kernel")
	}
	c, e := localidentity.CaptureCredentials()
	if e != nil || !installedRootProfile(c) {
		t.Fatal("measurement root credentials")
	}
	// Expected sender comes from independent actual kernel credential capture;
	// raw ancillary is decoded below using syscall's native cmsg parser.
	pid := os.Getpid()
	if pid < 1 || pid > 2147483647 {
		t.Fatal("measurement process")
	}
	identity := bridgeIdentity{pid: uint32(pid), groups: []uint32{0}}
	cases := []struct {
		name string
		run  func(*testing.T, bridgeIdentity)
	}{{"ABI", measurePacketABI}, {"LIMITS", measurePacketLimits}, {"TRUNCATION", measurePacketTruncation}, {"EMPTY_EOF", measurePacketEmptyEOF}, {"RIGHTS", measurePacketRights}, {"CANCEL", measurePacketCancel}}
	ok := true
	for _, c := range cases {
		if !t.Run(c.name, func(t *testing.T) {
			// Register first: this runs after every pair's LIFO cleanup, even
			// when acquisition or a case predicate calls Fatal.
			t.Cleanup(func() {
				nativePacketRoots.Lock()
				held := len(nativePacketRoots.held)
				nativePacketRoots.Unlock()
				if held != 0 {
					t.Error("measurement case pair uncertainty retained")
				}
			})
			c.run(t, identity)
		}) {
			ok = false
		}
	}
	if ok {
		fmt.Print(strings.TrimSuffix(packetMeasurementOutput, "PASS\n"))
	}
}
func measureFDFlags(fd int, command int) (uintptr, error) {
	v, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(command), 0)
	if e != 0 {
		return 0, e
	}
	return v, nil
}
func measurePacketPair(t *testing.T, id bridgeIdentity) (*nativePacketPair, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	p, e := acquireNativePacketPair(ctx)

	var fds []int
	if p != nil {
		if e == nil {
			fds = append(fds, p.originalFD[0], p.originalFD[1])
		}
		t.Cleanup(func() {
			_ = p.close()
			for _, fd := range fds {
				if _, e := measureFDFlags(fd, syscall.F_GETFD); e != syscall.EBADF {
					t.Error("measurement known descriptor close unconfirmed")
				}
			}
			nativePacketRoots.Lock()
			_, held := nativePacketRoots.held[p]
			nativePacketRoots.Unlock()
			// Another pair may still await its own cleanup. Require this
			// pair absent now; the case-level guard requires all absent last.
			if held {
				t.Error("measurement pair uncertainty retained")
			}
		})
	}

	if e != nil || p == nil {
		t.Fatal("measurement pair acquisition")
	}
	for i := range p.endpoints {
		if _, e = p.wrap(i, id); e != nil {
			t.Fatal("measurement duplicate acquisition")
		}
		raw, e := p.connections[i].SyscallConn()
		if e != nil {
			t.Fatal("measurement duplicate handle")
		}
		if raw.Control(func(fd uintptr) {
			if fd <= 2147483647 {
				fds = append(fds, int(fd))
			} else {
				t.Error("measurement descriptor range")
			}
		}) != nil {
			t.Fatal("measurement duplicate observation")
		}
	}
	return p, cancel
}
func measureRawIdentity(t *testing.T, control []byte, want bridgeIdentity) {
	t.Helper()
	msgs, e := syscall.ParseSocketControlMessage(control)
	if e != nil || len(msgs) != 1 {
		t.Fatal("measurement native cmsg count/alignment")
	}
	m := msgs[0]
	if m.Header.Level != syscall.SOL_SOCKET || m.Header.Type != 8 || len(m.Data) != 32 || m.Header.Len != uint32(syscall.CmsgLen(32)) {
		t.Fatal("measurement native cmsg layout")
	}
	// Independent fixed root/one-group oracle, not credentialBody/packetAncillary.
	wantWords := []uint32{0, want.pid, 0, 0, 0, 0, 1, 0}
	for i, v := range wantWords {
		if binary.LittleEndian.Uint32(m.Data[i*4:]) != v {
			t.Fatal("measurement kernel credentials")
		}
	}
	if len(control) < 16 || !bytes.Equal(control[12:16], []byte{0, 0, 0, 0}) {
		t.Fatal("measurement header padding")
	}
	if tail := control[syscall.CmsgLen(32):]; !bytes.Equal(tail, make([]byte, len(tail))) {
		t.Fatal("measurement tail padding")
	}
}
func measurePacketABI(t *testing.T, id bridgeIdentity) {
	p, _ := measurePacketPair(t, id)
	for _, fd := range p.originalFD {
		flags, e := measureFDFlags(fd, syscall.F_GETFD)
		if e != nil || flags&syscall.FD_CLOEXEC == 0 {
			t.Fatal("measurement original CLOEXEC")
		}
		flags, e = measureFDFlags(fd, syscall.F_GETFL)
		if e != nil || flags&syscall.O_NONBLOCK == 0 {
			t.Fatal("measurement original nonblocking")
		}
		v, e := syscall.GetsockoptInt(fd, 0, 3)
		if e != nil || v != 1 {
			t.Fatal("measurement persistent credentials")
		}
	}
	for side := 0; side < 2; side++ {
		sender := &nativePacketIO{p.connections[side]}
		receiver := &nativePacketIO{p.connections[1-side]}
		for packet := 0; packet < 3; packet++ {
			b := []byte{byte(packet + 1)}
			if n, e := sender.send(b); e != nil || n != 1 {
				t.Fatal("measurement record send")
			}
			var data [1025]byte
			var control [512]byte
			n, on, flags, e := receiver.receive(data[:], control[:])
			if e != nil || n != 1 || data[0] != b[0] || flags != syscall.MSG_EOR || on < 0 || on > len(control) {
				t.Fatal("measurement record flags")
			}
			measureRawIdentity(t, control[:on], id)
		}
	}
}
func measurePacketLimits(t *testing.T, id bridgeIdentity) {
	p, _ := measurePacketPair(t, id)
	payload := bytes.Repeat([]byte{'x'}, 1024)
	for j := 0; j < 8; j++ {
		for side := 0; side < 2; side++ {
			if p.endpoints[side].send(p.ctx, payload) != nil {
				t.Fatal("measurement exact send cap")
			}
			got, e := p.endpoints[1-side].receive(p.ctx)
			if e != nil || !bytes.Equal(got, payload) {
				t.Fatal("measurement exact receive cap")
			}
		}
	}
	if p.endpoints[0].send(p.ctx, []byte{'x'}) == nil {
		t.Fatal("measurement ninth packet admitted")
	}
}
func measurePacketTruncation(t *testing.T, id bridgeIdentity) {
	p, _ := measurePacketPair(t, id)
	sender := &nativePacketIO{p.connections[0]}
	receiver := &nativePacketIO{p.connections[1]}
	if n, e := sender.send(bytes.Repeat([]byte{'x'}, 1026)); e != nil || n != 1026 {
		t.Fatal("measurement short-read send")
	}
	var data [1025]byte
	var control [512]byte
	n, on, flags, e := receiver.receive(data[:], control[:])
	// Source-derived expectation: Unix seqpacket retains a short-read tail,
	// without atomic discard/MSG_TRUNC; only the final part has EOR.
	if e != nil || n != len(data) || flags != 0 || on <= 0 || on > len(control) {
		t.Fatalf("measurement short-read prefix: n=%d control=%d flags=%d error=%t", n, on, flags, e != nil)
	}
	if !bytes.Equal(data[:], bytes.Repeat([]byte{'x'}, len(data))) {
		t.Fatal("measurement short-read prefix bytes")
	}
	measureRawIdentity(t, control[:on], id)
	var tail [1]byte
	n, on, flags, e = receiver.receive(tail[:], control[:])
	if e != nil || n != 1 || tail[0] != 'x' || on != 0 || flags != syscall.MSG_EOR {
		t.Fatalf("measurement retained tail: n=%d control=%d flags=%d error=%t", n, on, flags, e != nil)
	}
	// Draining is confined to this raw observation. The endpoint never
	// reassembles a partial record or accepts the oversized complete record.
	if n, e := sender.send(bytes.Repeat([]byte{'x'}, 1025)); e != nil || n != 1025 {
		t.Fatal("measurement one-over send")
	}
	if _, e = p.endpoints[1].receive(p.ctx); e == nil || e == io.EOF {
		t.Fatal("measurement one-over payload admitted or misclassified EOF")
	}

	q, _ := measurePacketPair(t, id)
	raw, e := q.connections[0].SyscallConn()
	if e != nil {
		t.Fatal("measurement incomplete sender handle")
	}
	var sent int
	var sendErr error
	e = raw.Write(func(fd uintptr) bool {
		if fd > 2147483647 {
			sendErr = errClient
			return true
		}
		// Deliberately omit EOR for a one-byte positive payload. Acceptance
		// must require a complete record independently of the payload cap.
		sent, sendErr = syscall.SendmsgN(int(fd), []byte{'x'}, nil, nil, 0)
		return packetPollComplete(sent, 0, sendErr == syscall.EAGAIN || sendErr == syscall.EWOULDBLOCK)
	})
	if e != nil || sendErr != nil || sent != 1 {
		t.Fatal("measurement incomplete record send")
	}
	if _, e = q.endpoints[1].receive(q.ctx); e == nil || e == io.EOF {
		t.Fatal("measurement incomplete record admitted or misclassified EOF")
	}
	if _, e = q.endpoints[1].receive(q.ctx); e == nil || e == io.EOF {
		t.Fatal("measurement incomplete record revived")
	}
}
func measurePacketEmptyEOF(t *testing.T, id bridgeIdentity) {
	p, _ := measurePacketPair(t, id)
	sender := &nativePacketIO{p.connections[0]}
	receiver := &nativePacketIO{p.connections[1]}
	if n, e := sender.send(nil); e != nil || n != 0 {
		t.Fatal("measurement empty record send")
	}
	var data [1]byte
	var control [512]byte
	n, on, flags, e := receiver.receive(data[:], control[:])
	// Zero input creates no data mbuf/EOR marker; persistent credentials
	// still produce a control-only message. It must not become clean EOF.
	if e != nil || n != 0 || flags != 0 || on <= 0 || on > len(control) {
		t.Fatalf("measurement empty control: n=%d control=%d flags=%d error=%t", n, on, flags, e != nil)
	}
	measureRawIdentity(t, control[:on], id)
	if sender.shutdownWrite() != nil {
		t.Fatal("measurement write-half shutdown")
	}
	n, on, flags, e = receiver.receive(data[:], control[:])
	if e != nil || n != 0 || on != 0 || flags != 0 {
		t.Fatalf("measurement shutdown EOF: n=%d control=%d flags=%d error=%t", n, on, flags, e != nil)
	}
	q, _ := measurePacketPair(t, id)
	other := &nativePacketIO{q.connections[0]}
	if _, e = other.send(nil); e != nil {
		t.Fatal("measurement empty rejection send")
	}
	if _, e = q.endpoints[1].receive(q.ctx); e == nil || e == io.EOF {
		t.Fatal("measurement empty control admitted or misclassified EOF")
	}
	if _, e = q.endpoints[1].receive(q.ctx); e == nil || e == io.EOF {
		t.Fatal("measurement empty control revived")
	}
}
func measurePacketRights(t *testing.T, id bridgeIdentity) {
	p, _ := measurePacketPair(t, id)
	var files []*os.File
	var fds []int
	for i := 0; i < 3; i++ {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal("measurement rights canary")
		}
		files = append(files, r, w)
		fds = append(fds, int(r.Fd()))
	}
	t.Cleanup(func() {
		for _, f := range files {
			_ = f.Close()
		}
	})
	marked, closed := 0, 0
	p.endpoints[1].mark = func(fd int) error {
		flags, e := measureFDFlags(fd, syscall.F_GETFD)
		if e != nil || flags&syscall.FD_CLOEXEC == 0 {
			t.Error("measurement atomic received CLOEXEC")
		}
		marked++
		return packetMarkFD(fd)
	}
	p.endpoints[1].closeFD = func(fd int) error {
		e := syscall.Close(fd)
		closed++
		if _, probe := measureFDFlags(fd, syscall.F_GETFD); probe != syscall.EBADF {
			t.Error("measurement received close unconfirmed")
		}
		return e
	}
	raw, e := p.connections[0].SyscallConn()
	if e != nil {
		t.Fatal("measurement sender handle")
	}
	var sendErr error
	e = raw.Write(func(fd uintptr) bool {
		if fd > 2147483647 {
			sendErr = errClient
			return true
		}
		_, sendErr = syscall.SendmsgN(int(fd), []byte{'x'}, syscall.UnixRights(fds...), nil, syscall.MSG_EOR)
		return sendErr != syscall.EAGAIN && sendErr != syscall.EWOULDBLOCK
	})
	if e != nil || sendErr != nil {
		t.Fatal("measurement rights send")
	}
	if _, e = p.endpoints[1].receive(p.ctx); e == nil || marked != 3 || closed != 3 {
		t.Fatal("measurement rights rejection/accounting")
	}
}

type measurementReceiveProbe struct {
	*nativePacketIO
	entered chan struct{}
}

func (p *measurementReceiveProbe) receive(b, o []byte) (int, int, int, error) {
	close(p.entered)
	return p.nativePacketIO.receive(b, o)
}
func measurePacketCancel(t *testing.T, id bridgeIdentity) {
	p, cancel := measurePacketPair(t, id)
	entered := make(chan struct{})
	p.endpoints[1].io = &measurementReceiveProbe{&nativePacketIO{p.connections[1]}, entered}
	done := make(chan error, 1)
	go func() { _, e := p.endpoints[1].receive(p.ctx); done <- e }()
	<-entered
	cancel()
	// Actual receive method entry/return and close/watch joins, not proof of a
	// particular sleeping kernel instruction or all process FD leak freedom.
	if e := <-done; e == nil {
		t.Fatal("measurement cancellation returned data")
	}
	if p.endpoints[1].close() == nil {
		t.Fatal("measurement canceled endpoint revived")
	}
}
