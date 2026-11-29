// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// All connections below are in-memory counters. These tests invoke no driver,
// kernel capture, file/socket/child, native fixture or real database operation.
func protocolFixture(t *testing.T) (databasePlan, *durableconfig.Config, time.Time, []byte) {
	t.Helper()
	p := backendFixture(t)
	b, e := encodeConfig(p.values)
	if e != nil {
		t.Fatal(e)
	}
	c, e := durableconfig.Parse(b)
	if e != nil {
		t.Fatal(e)
	}
	d := time.Now().Add(30 * time.Second)
	packet, e := encodeRequest(c, p.initial, p.peer, d)
	if e != nil {
		t.Fatal(e)
	}
	return p, c, d, packet
}
func TestDatabaseProtocolOwnedCanonicalRoutes(t *testing.T) {
	p, c, d, packet := protocolFixture(t)
	decoded, e := readRequest(bytes.NewReader(packet), d)
	if e != nil || decoded.administrator || decoded.peer != p.peer || decoded.values.Database != p.values.Database {
		t.Fatal("writer metadata binding")
	}
	p.initial.Groups[0] = 42
	if decoded.initial.Groups[0] == 42 {
		t.Fatal("groups aliased")
	}
	root := localidentity.Credentials{Groups: []uint32{0}}
	admin, e := InstallerRequest(c, root, InstallerBinding{SystemIdentifier: 88776655, ListenerPID: 49152}, d)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := readRequest(bytes.NewReader(admin), d)
	if e != nil || !plan.administrator || plan.peer != "root" {
		t.Fatal("fixed root route")
	}
	if _, e = InstallerRequest(c, decoded.initial, InstallerBinding{SystemIdentifier: 88776655, ListenerPID: 49152}, d); e != ErrAdmission {
		t.Fatal("writer chose administrator route")
	}
	if _, e = WriterRequest(c, nil, decoded.initial, d); e != ErrAdmission {
		t.Fatal("missing original identity plan accepted")
	}
}
func TestDatabaseProtocolRefusesMalformedOrSubstitutedRequest(t *testing.T) {
	_, _, d, packet := protocolFixture(t)
	for _, alter := range []func([]byte) []byte{
		func(b []byte) []byte { return b[:3] }, func(b []byte) []byte { binary.BigEndian.PutUint32(b, MaxRequestBytes+1); return b },
		func(b []byte) []byte { return b[:len(b)-1] },
		func(b []byte) []byte {
			body := append([]byte(" "), b[4:]...)
			out := make([]byte, 4)
			binary.BigEndian.PutUint32(out, uint32(len(body)))
			return append(out, body...)
		},
		func(b []byte) []byte {
			body := bytes.Replace(b[4:], []byte(`"version":8`), []byte(`"version":8,"version":8`), 1)
			out := make([]byte, 4)
			binary.BigEndian.PutUint32(out, uint32(len(body)))
			return append(out, body...)
		},
		func(b []byte) []byte {
			var r request
			_ = json.Unmarshal(b[4:], &r)
			r.Credentials.SavedUID++
			body, _ := json.Marshal(r)
			out := make([]byte, 4)
			binary.BigEndian.PutUint32(out, uint32(len(body)))
			return append(out, body...)
		},
	} {
		if _, e := readRequest(bytes.NewReader(alter(bytes.Clone(packet))), d); e != ErrAdmission {
			t.Fatal("malformed request accepted")
		}
	}
	if _, e := readRequest(bytes.NewReader(packet), d.Add(time.Nanosecond)); e != ErrAdmission {
		t.Fatal("deadline substitution accepted")
	}
}

type protocolConnection struct {
	opens, locks, checks, closes int
	busy                         bool
	lockErr, closeErr            error
	ctx                          context.Context
}

func (f *protocolConnection) open(ctx context.Context) error { f.opens++; f.ctx = ctx; return nil }
func (f *protocolConnection) tryLock(context.Context) (bool, error) {
	f.locks++
	return !f.busy, f.lockErr
}
func (f *protocolConnection) check(context.Context) error { f.checks++; return nil }
func (f *protocolConnection) close(ctx context.Context) error {
	if f.ctx != ctx {
		panic("cleanup budget replaced")
	}
	f.closes++
	return f.closeErr
}
func responseCodes(t *testing.T, b []byte) []Response {
	t.Helper()
	var codes []Response
	r := bytes.NewReader(b)
	for r.Len() > 0 {
		c, e := ReadResponse(r)
		if e != nil {
			t.Fatal(e)
		}
		codes = append(codes, c)
	}
	return codes
}

func TestDatabaseProtocolConnectedAdmissionAndConfirmedShutdown(t *testing.T) {
	p, _, d, packet := protocolFixture(t)
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	f := &protocolConnection{}
	var output bytes.Buffer
	input := append(bytes.Clone(packet), []byte("VVC")...)
	e := serve(ctx, bytes.NewReader(input), &output, p.initial, func() (localidentity.Credentials, error) { return p.initial, nil }, func(databasePlan) databaseConnection { return f })
	if e != nil || f.opens != 1 || f.locks != 1 || f.checks != 2 || f.closes != 1 {
		t.Fatal("connected prefix or single cleanup", e, f)
	}
	if got := responseCodes(t, output.Bytes()); !bytes.Equal(responsesBytes(got), responsesBytes([]Response{Ready, Checked, Checked, Closed})) {
		t.Fatal("phase sequence", got)
	}
}
func responsesBytes(r []Response) []byte {
	b := make([]byte, len(r))
	for i, v := range r {
		b[i] = byte(v)
	}
	return b
}
func TestDatabaseProtocolBusyCleanupPrecedenceAndNoCloseRetry(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		t.Run(strconv.FormatBool(uncertain), func(t *testing.T) {
			p, _, d, packet := protocolFixture(t)
			ctx, cancel := context.WithDeadline(context.Background(), d)
			defer cancel()
			f := &protocolConnection{busy: true, lockErr: ErrBusy}
			if uncertain {
				f.closeErr = errors.New("unknown original close")
			}
			var output bytes.Buffer
			e := serve(ctx, bytes.NewReader(packet), &output, p.initial, func() (localidentity.Credentials, error) { return p.initial, nil }, func(databasePlan) databaseConnection { return f })
			expected, code := ErrBusy, Busy
			if uncertain {
				expected, code = ErrCleanup, CleanupUnconfirmed
			}
			if e != expected || f.closes != 1 || f.checks != 0 || !bytes.Equal(responsesBytes(responseCodes(t, output.Bytes())), []byte{byte(code)}) {
				t.Fatal("busy/cleanup classification", e, f)
			}
		})
	}
}
func TestDatabaseProtocolTerminalFailureCannotEmitSuccess(t *testing.T) {
	for _, commands := range []string{"", "X", "CV", string(bytes.Repeat([]byte{'V'}, MaxChecks+1))} {
		p, _, d, packet := protocolFixture(t)
		ctx, cancel := context.WithDeadline(context.Background(), d)
		f := &protocolConnection{}
		var output bytes.Buffer
		e := serve(ctx, bytes.NewReader(append(packet, []byte(commands)...)), &output, p.initial, func() (localidentity.Credentials, error) { return p.initial, nil }, func(databasePlan) databaseConnection { return f })
		cancel()
		if e != ErrAdmission || f.closes != 1 {
			t.Fatal("bad phase admitted", e)
		}
		for _, c := range responseCodes(t, output.Bytes()) {
			if c == Closed {
				t.Fatal("invalid input emitted success")
			}
		}
	}
}
func TestDatabaseProtocolKernelMismatchPrecedesEngine(t *testing.T) {
	p, _, d, packet := protocolFixture(t)
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	p.initial.SavedUID++
	called := false
	e := serve(ctx, bytes.NewReader(packet), io.Discard, p.initial, func() (localidentity.Credentials, error) { return p.initial, nil }, func(databasePlan) databaseConnection { called = true; return &protocolConnection{} })
	if e != ErrAdmission || called {
		t.Fatal("kernel mismatch reached engine")
	}
}
func TestDatabaseProtocolPrivateEnvironmentAndResponseCaps(t *testing.T) {
	d := time.Now().Add(30 * time.Second)
	env := []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", DeadlineEnvironment + "=" + strconv.FormatInt(d.UnixNano(), 10)}
	if got, e := entryDeadline(env); e != nil || got.UnixNano() != d.UnixNano() {
		t.Fatal("exact environment refused")
	}
	for _, v := range []string{"HOME=/foreign", "PGHOST=/foreign", env[0]} {
		if _, e := entryDeadline(append(append([]string{}, env...), v)); e != ErrAdmission {
			t.Fatal("ambient input accepted")
		}
	}
	for _, code := range []Response{Ready, Checked, Closed, Busy, Rejected, CleanupUnconfirmed} {
		var b bytes.Buffer
		if WriteResponse(&b, code) != nil {
			t.Fatal("encode")
		}
		got, e := ReadResponse(&b)
		if e != nil || got != code {
			t.Fatal("roundtrip")
		}
	}
	for _, b := range [][]byte{nil, {'A', 'E', 'D', 'B', 8, 0, 0, 0}, {'A', 'E', 'D', 'B', 8, 1, 1, 0}} {
		if _, e := ReadResponse(bytes.NewReader(b)); e != ErrAdmission {
			t.Fatal("response shape accepted")
		}
	}
	// The admitted v8 wire header is valid. Test every other byte as a
	// version refusal rather than retaining a formerly unsupported v8 case.
	for version := 0; version < 256; version++ {
		b := []byte{'A', 'E', 'D', 'B', byte(version), 1, 0, 0}
		code, err := ReadResponse(bytes.NewReader(b))
		if version == 8 {
			if err != nil || code != Ready {
				t.Fatal("admitted v8 response refused")
			}
		} else if err != ErrAdmission {
			t.Fatalf("unsupported response version %d accepted", version)
		}
	}
}

func TestDatabaseProtocolInstallerNativeBindingRequired(t *testing.T) {
	_, config, deadline, writer := protocolFixture(t)
	root := localidentity.Credentials{Groups: []uint32{0}}
	binding := InstallerBinding{SystemIdentifier: ^uint64(0), ListenerPID: 2147483647}
	packet, err := InstallerRequest(config, root, binding, deadline)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := readRequest(bytes.NewReader(packet), deadline)
	if err != nil || plan.installer != binding || !backendPlanValid(plan) {
		t.Fatal("original native comparison metadata lost")
	}
	for _, bad := range []InstallerBinding{{}, {SystemIdentifier: 1}, {ListenerPID: 1}, {SystemIdentifier: 1, ListenerPID: 2147483648}} {
		if _, err = InstallerRequest(config, root, bad, deadline); err != ErrAdmission {
			t.Fatal("missing native identity admitted")
		}
	}
	var r request
	if json.Unmarshal(writer[4:], &r) != nil {
		t.Fatal("fixture")
	}
	r.Installer = &binding
	for _, entry := range []request{r, {Version: 1, Config: r.Config, Credentials: r.Credentials, Peer: r.Peer, Deadline: r.Deadline}, {Version: 2, Config: r.Config, Credentials: r.Credentials, Peer: r.Peer, Deadline: r.Deadline}, {Version: 3, Config: r.Config, Credentials: r.Credentials, Peer: r.Peer, Deadline: r.Deadline}, {Version: 4, Config: r.Config, Credentials: r.Credentials, Peer: r.Peer, Deadline: r.Deadline}, {Version: 5, Config: r.Config, Credentials: r.Credentials, Peer: r.Peer, Deadline: r.Deadline}, {Version: 6, Config: r.Config, Credentials: r.Credentials, Peer: r.Peer, Deadline: r.Deadline}} {
		b, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		framed := make([]byte, 4+len(b))
		binary.BigEndian.PutUint32(framed[:4], uint32(len(b)))
		copy(framed[4:], b)
		if _, err = readRequest(bytes.NewReader(framed), deadline); err != ErrAdmission {
			t.Fatal("writer binding injection or legacy protocol admitted")
		}
	}
	if _, err = encodeRequest(config, root, "root", deadline); err != ErrAdmission {
		t.Fatal("unbound original installer packet admitted")
	}
}
