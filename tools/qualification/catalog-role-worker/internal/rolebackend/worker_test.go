// SPDX-License-Identifier: BSD-3-Clause
package rolebackend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
)

// Independent server schemas, packet encoder and SQL observations. None use
// production wire/worker schema tables or a pgx protocol encoder.
var namesTest = [][]string{
	{"read_only", "repeatable_read", "client_encoding", "standard_strings", "search_path", "timezone", "datestyle", "statement_timeout", "lock_timeout"},
	{"peer", "identity_equal", "target_equal", "version_equal", "target_count"},
	{"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent"},
	{"forbidden_membership"}, {"forbidden_setting"},
}
var typesTest = [][]uint32{{16, 16, 16, 16, 16, 16, 16, 16, 16}, {25, 16, 16, 16, 20}, {25, 16, 16, 16, 16, 16, 16, 16, 23, 16, 16}, {16}, {16}}
var rolesTest = []string{"aervium_bookkeeping_executor", "aervium_migrator", "aervium_runtime", "aervium_storage_owner"}

func frameTest(kind byte, body []byte) []byte {
	b := []byte{kind}
	b = binary.BigEndian.AppendUint32(b, uint32(4+len(body)))
	return append(b, body...)
}
func tagTest(tag string, status byte) []byte {
	return append(frameTest('C', append([]byte(tag), 0)), frameTest('Z', []byte{status})...)
}
func descriptionTest(index int) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(namesTest[index])))
	for i, name := range namesTest[index] {
		b = append(b, []byte(name)...)
		b = append(b, 0)
		b = binary.BigEndian.AppendUint32(b, 0)
		b = binary.BigEndian.AppendUint16(b, 0)
		b = binary.BigEndian.AppendUint32(b, typesTest[index][i])
		b = binary.BigEndian.AppendUint16(b, 65535)
		b = binary.BigEndian.AppendUint32(b, 0xffffffff)
		b = binary.BigEndian.AppendUint16(b, 0)
	}
	return frameTest('T', b)
}
func rowTest(cells []*string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(cells)))
	for _, s := range cells {
		if s == nil {
			b = binary.BigEndian.AppendUint32(b, 0xffffffff)
		} else {
			b = binary.BigEndian.AppendUint32(b, uint32(len(*s)))
			b = append(b, []byte(*s)...)
		}
	}
	return frameTest('D', b)
}
func stringsTest(values ...string) []*string {
	out := make([]*string, len(values))
	for i, v := range values {
		v := v
		out[i] = &v
	}
	return out
}
func replyTest(index int, peer, mode string) []byte {
	b := descriptionTest(index)
	count := 0
	switch index {
	case 0:
		values := stringsTest("t", "t", "t", "t", "t", "t", "t", "t", "t")
		if mode == "false-b00" {
			values[3] = stringsTest("f")[0]
		}
		b = append(b, rowTest(values)...)
		count = 1
	case 1:
		b = append(b, rowTest(stringsTest(peer, "t", "t", "t", "1"))...)
		count = 1
	case 2:
		for _, name := range rolesTest {
			login := "f"
			if name == "aervium_runtime" || name == "aervium_migrator" {
				login = "t"
			}
			b = append(b, rowTest(stringsTest(name, "f", "f", "f", "f", login, "f", "f", "-1", "t", "t"))...)
			count++
		}
	case 3, 4:
		if mode == "denial-row" && index == 3 {
			b = append(b, rowTest(stringsTest("t"))...)
			count = 1
		}
	}
	b = append(b, tagTest("SELECT "+strconv.Itoa(count), 'T')...)
	if mode == "huge-field-count" && index == 2 {
		return frameTest('D', []byte{255, 255})
	}
	if mode == "wrong-int4" && index == 2 {
		b = bytes.Replace(b, []byte{0, 0, 0, 23}, []byte{0, 0, 0, 20}, 1)
	}
	if mode == "nonminimal-int" && index == 1 {
		b = descriptionTest(index)
		b = append(b, rowTest(stringsTest(peer, "t", "t", "t", "01"))...)
		b = append(b, tagTest("SELECT 1", 'T')...)
	}
	return b
}
func startupTest(mode string) []byte {
	if mode == "password-auth" {
		return frameTest('R', []byte{0, 0, 0, 3})
	}
	if mode == "notice-canary" {
		return frameTest('N', []byte("Mprivate-error-canary\x00\x00"))
	}
	b := frameTest('R', []byte{0, 0, 0, 0})
	key := binary.BigEndian.AppendUint32(nil, 4321)
	key = binary.BigEndian.AppendUint32(key, 1)
	b = append(b, frameTest('K', key)...)
	for _, kv := range [][2]string{{"client_encoding", "UTF8"}, {"standard_conforming_strings", "on"}} {
		v := append([]byte(kv[0]), 0)
		v = append(v, []byte(kv[1])...)
		v = append(v, 0)
		b = append(b, frameTest('S', v)...)
	}
	return append(b, frameTest('Z', []byte{'I'})...)
}
func readStartupTest(conn net.Conn) (map[string]string, error) {
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n < 8 || n > 4096 {
		return nil, errors.New("startup size")
	}
	body := make([]byte, int(n)-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(body[:4]) != 196608 {
		return nil, errors.New("startup version")
	}
	parts := bytes.Split(body[4:], []byte{0})
	if len(parts) < 3 || len(parts)%2 != 0 || len(parts[len(parts)-1]) != 0 || len(parts[len(parts)-2]) != 0 {
		return nil, errors.New("startup fields")
	}
	got := map[string]string{}
	for i := 0; i < len(parts)-2; i += 2 {
		key := string(parts[i])
		if _, ok := got[key]; ok {
			return nil, errors.New("duplicate startup key")
		}
		got[key] = string(parts[i+1])
	}
	return got, nil
}
func readRequestTest(conn net.Conn) (byte, string, error) {
	var h [5]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return 0, "", err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n < 4 || n > 16384 {
		return 0, "", errors.New("request size")
	}
	b := make([]byte, int(n)-4)
	if _, err := io.ReadFull(conn, b); err != nil {
		return 0, "", err
	}
	if h[0] == 'X' && len(b) == 0 {
		return 'X', "", nil
	}
	if h[0] != 'Q' || len(b) == 0 || b[len(b)-1] != 0 {
		return 0, "", errors.New("non-simple query")
	}
	return 'Q', string(b[:len(b)-1]), nil
}

type observedTest struct {
	queries []string
	startup map[string]string
	closed  bool
	err     error
}

func serverTest(conn net.Conn, peer, mode string, done chan<- observedTest) {
	defer conn.Close()
	out := observedTest{}
	defer func() { done <- out }()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	values, err := readStartupTest(conn)
	if err != nil {
		out.err = err
		return
	}
	out.startup = values
	send := func(b []byte) bool {
		if mode == "fragmented" {
			for _, c := range b {
				if _, e := conn.Write([]byte{c}); e != nil {
					out.err = e
					return false
				}
			}
			return true
		}
		_, e := conn.Write(b)
		if e != nil {
			out.err = e
			return false
		}
		return true
	}
	if !send(startupTest(mode)) {
		return
	}
	step := 0
	for {
		kind, sql, e := readRequestTest(conn)
		if e != nil {
			out.err = e
			return
		}
		if kind == 'X' {
			out.closed = true
			return
		}
		out.queries = append(out.queries, sql)
		if mode == "truncated" && step == 3 {
			send(descriptionTest(0)[:7])
			return
		}
		if mode == "slow-query" && step == 3 {
			var one [1]byte
			_, out.err = conn.Read(one[:])
			return
		}
		var response []byte
		switch step {
		case 0:
			response = append(frameTest('C', []byte("SET\x00")), tagTest("SET", 'I')...)
		case 1:
			response = tagTest("BEGIN", 'T')
		case 2, 4, 6, 8, 10, 12:
			response = append(frameTest('C', []byte("SET\x00")), tagTest("SET", 'T')...)
		case 3:
			response = replyTest(0, peer, mode)
		case 5:
			response = replyTest(1, peer, mode)
		case 7:
			response = replyTest(2, peer, mode)
		case 9:
			response = replyTest(3, peer, mode)
		case 11:
			response = replyTest(4, peer, mode)
		case 13:
			response = tagTest("ROLLBACK", 'I')
			if mode == "wrong-rollback" {
				response = tagTest("ROLLBACK", 'T')
			}
		default:
			out.err = errors.New("extra SQL")
			return
		}
		if !send(response) {
			return
		}
		step++
	}
}

type closeFaultTest struct {
	net.Conn
	calls int
	err   error
}

func (c *closeFaultTest) Close() error { c.calls++; c.Conn.Close(); return c.err }

type transcriptOwnerTest struct {
	data     *bytes.Reader
	commands []byte
	finished bool
}

func (o *transcriptOwnerTest) Read(_ context.Context, b []byte) (int, error) { return o.data.Read(b) }
func (o *transcriptOwnerTest) Write(_ context.Context, b []byte) (int, error) {
	o.commands = append(o.commands, b...)
	return len(b), nil
}
func (o *transcriptOwnerTest) Finish(context.Context, int64, bool) error {
	o.finished = true
	return nil
}

type liveOwnerTest struct {
	input  *io.PipeWriter
	output *io.PipeReader
	done   chan error
}

func (o *liveOwnerTest) Read(_ context.Context, b []byte) (int, error) { return o.output.Read(b) }
func (o *liveOwnerTest) Write(_ context.Context, b []byte) (int, error) {
	n, err := o.input.Write(b)
	if err == nil && len(b) == 1 && b[0] == 'C' {
		err = o.input.Close()
	}
	return n, err
}
func (o *liveOwnerTest) Finish(_ context.Context, _ int64, graceful bool) error {
	err := <-o.done
	if err != nil || !graceful {
		return errCleanup
	}
	return nil
}

func assertSQLTest(t *testing.T, out observedTest) {
	t.Helper()
	if !out.closed || out.err != nil || len(out.queries) != 14 {
		t.Fatalf("incomplete driver sequence: %v", out.err)
	}
	wantStartup := map[string]string{"user": out.startup["user"], "database": "aervium_fixture", "client_encoding": "UTF8", "standard_conforming_strings": "on", "search_path": "pg_catalog", "TimeZone": "UTC", "DateStyle": "ISO, YMD", "application_name": "aervium-role-fixture-v1", "default_transaction_read_only": "on", "statement_timeout": "5000", "lock_timeout": "5000"}
	if !reflect.DeepEqual(out.startup, wantStartup) {
		t.Fatal("unexpected startup parameters")
	}
	if out.queries[1] != "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;" || out.queries[13] != "ROLLBACK;" {
		t.Fatal("transaction SQL differs")
	}
	previous := int64(5000)
	last := int64(0)
	for _, index := range []int{0, 2, 4, 6, 8, 10, 12} {
		prefix := "SET "
		if index != 0 {
			prefix = "SET LOCAL "
		}
		sql := out.queries[index]
		part := strings.TrimPrefix(sql, prefix+"statement_timeout = '")
		msText, _, ok := strings.Cut(part, "ms'; ")
		if !ok {
			t.Fatal("timeout template")
		}
		ms, err := strconv.ParseInt(msText, 10, 64)
		want := prefix + "statement_timeout = '" + msText + "ms'; " + prefix + "lock_timeout = '" + msText + "ms';"
		if err != nil || ms <= 0 || ms > previous || want != sql {
			t.Fatal("timeout renewed or changed")
		}
		previous = ms
		if index == 2 {
			last = ms
		}
	}
	// Independently fixed B00 bytes from the source-validated template. Compare
	// both substitution and all nine predicates, without the production variable.
	bytesOnDisk, err := os.ReadFile("b00.sql")
	if err != nil {
		t.Fatal(err)
	}
	if out.queries[3] != strings.Replace(string(bytesOnDisk), "<remaining_ms>", strconv.FormatInt(last, 10), 1) {
		t.Fatal("B00 bytes differ")
	}
	for i, index := range []int{5, 7, 9, 11} {
		b, err := os.ReadFile(fmt.Sprintf("../catalogroles/queries/r%02d.sql", i))
		if err != nil || out.queries[index] != string(b) {
			t.Fatal("probe bytes differ")
		}
	}
}

func childTest(t *testing.T, mode, peer string, extra []string) {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-test.run=^TestIsolatedWorkerCase$", "--", "private-worker-test", mode, peer)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}, extra...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated %s failed: %v\n%s", mode, err, out)
	}
}
func TestBothPeersRealDriver(t *testing.T) {
	for _, p := range []string{"aervium_runtime", "aervium_migrator"} {
		for _, mode := range []string{"normal", "fragmented", "streamed"} {
			t.Run(mode+"/"+p, func(t *testing.T) { childTest(t, mode, p, nil) })
		}
	}
}
func TestRealDriverFailures(t *testing.T) {
	for _, mode := range []string{"password-auth", "notice-canary", "false-b00", "huge-field-count", "wrong-int4", "nonminimal-int", "truncated", "wrong-rollback", "slow-query", "close-error", "partial-dial", "bad-command", "trailing-command", "denial-row", "short-output"} {
		t.Run(mode, func(t *testing.T) { childTest(t, mode, "aervium_runtime", nil) })
	}
}
func TestEnvironmentBeforeParserAndDial(t *testing.T) {
	for _, entry := range []string{"HOME=", "USER=", "PGPASSWORD=private-password-canary", "PGSERVICE=canary", "PGHOST=", "SSL_CERT_FILE=canary", "LANG=canary"} {
		t.Run(strings.SplitN(entry, "=", 2)[0], func(t *testing.T) { childTest(t, "environment", "aervium_runtime", []string{entry}) })
	}
	childTest(t, "wrong-peer", "aervium_other", nil)
}
func TestOneShotDialAndNoResolution(t *testing.T) { childTest(t, "factory", "aervium_runtime", nil) }
func TestIsolatedWorkerCase(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-3] != "private-worker-test" {
		return
	}
	mode, peer := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	if mode == "environment" || mode == "wrong-peer" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		count := 0
		cfg, _, err := config(ctx, peer, func(context.Context, string, string) (net.Conn, error) { count++; return nil, nil })
		if err != errObservation || cfg != nil || count != 0 {
			t.Fatal("input reached parser/dial")
		}
		return
	}
	if mode == "factory" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		count := 0
		a, b := net.Pipe()
		defer b.Close()
		cfg, c, err := config(ctx, peer, func(context.Context, string, string) (net.Conn, error) { count++; return a, nil })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.LookupFunc(ctx, "private-host-canary"); err == nil {
			t.Fatal("resolution allowed")
		}
		if conn, err := cfg.DialFunc(ctx, "tcp", socket); err == nil || conn != nil || count != 0 {
			t.Fatal("network dial allowed")
		}
		if conn, err := cfg.DialFunc(ctx, "unix", socket+"x"); err == nil || conn != nil || count != 0 {
			t.Fatal("alternate socket")
		}
		conn, err := cfg.DialFunc(ctx, "unix", socket)
		if err != nil || conn == nil || count != 1 {
			t.Fatal("fixed primary dial")
		}
		if more, err := cfg.DialFunc(ctx, "unix", socket); err == nil || more != nil || count != 1 {
			t.Fatal("cancel/retry dial opened socket")
		}
		if c.denied != 3 || c.close() != nil {
			t.Fatal("dial accounting/cleanup")
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if mode == "slow-query" {
		ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
	}
	client, server := net.Pipe()
	closed := make(chan observedTest, 1)
	go serverTest(server, peer, mode, closed)
	raw := &closeFaultTest{Conn: client}
	if mode == "close-error" {
		raw.err = errors.New("private-close-canary")
	}
	dials := 0
	dial := func(c context.Context, network, address string) (net.Conn, error) {
		dials++
		if network != "unix" || address != socket {
			t.Fatal("target changed")
		}
		if mode == "partial-dial" {
			return raw, errors.New("private-partial-canary")
		}
		return raw, nil
	}
	commands := "0123C"
	if mode == "bad-command" {
		commands = "1023C"
	}
	if mode == "trailing-command" {
		commands += "x"
	}
	var data bytes.Buffer
	var output io.Writer = &data
	if mode == "short-output" {
		output = shortOutputTest{}
	}
	if mode == "streamed" {
		reader, writer := io.Pipe()
		replyReader, replyWriter := io.Pipe()
		finished := make(chan error, 1)
		go func() {
			err := run(ctx, peer, reader, replyWriter, dial)
			replyWriter.Close()
			reader.Close()
			finished <- err
		}()
		o := &liveOwnerTest{input: writer, output: replyReader, done: finished}
		session, e := catalogworker.New(ctx, o)
		if e != nil {
			t.Fatal(e)
		}
		result, e := catalogroles.Collect(ctx, peer, session)
		if e != nil || len(result.Bytes) != 1005 || hex.EncodeToString(result.SHA256[:]) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" {
			t.Fatalf("concurrent real-driver adapter failed: %v", e)
		}
		observation := <-closed
		assertSQLTest(t, observation)
		if dials != 1 || raw.calls != 1 {
			t.Fatal("live stream ownership")
		}
		return
	}
	err := run(ctx, peer, strings.NewReader(commands), output, dial)
	observation := <-closed
	normal := mode == "normal" || mode == "fragmented" || mode == "denial-row"
	if normal {
		if err != nil {
			t.Fatal(err)
		}
		assertSQLTest(t, observation)
		if mode != "denial-row" {
			o := &transcriptOwnerTest{data: bytes.NewReader(data.Bytes())}
			session, e := catalogworker.New(ctx, o)
			if e != nil {
				t.Fatal(e)
			}
			result, e := catalogroles.Collect(ctx, peer, session)
			if e != nil || len(result.Bytes) != 1005 || hex.EncodeToString(result.SHA256[:]) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" || sha256.Sum256(result.Bytes) != result.SHA256 || !o.finished || string(o.commands) != "0123C" {
				t.Fatalf("full synthetic integration failed: %v", e)
			}
		} else {
			o := &transcriptOwnerTest{data: bytes.NewReader(data.Bytes())}
			session, e := catalogworker.New(ctx, o)
			if e != nil {
				t.Fatal(e)
			}
			result, e := catalogroles.Collect(ctx, peer, session)
			if e == nil || result.Bytes != nil || result.SHA256 != [32]byte{} {
				t.Fatal("forbidden first row admitted")
			}
		}
	} else {
		if err == nil || strings.Contains(err.Error(), "canary") || bytes.Contains(data.Bytes(), []byte("canary")) || bytes.Contains(data.Bytes(), []byte("\"kind\":\"closed\"")) {
			t.Fatal("unsafe failure output")
		}
		if mode != "short-output" {
			lines := bytes.Split(bytes.TrimSuffix(data.Bytes(), []byte{'\n'}), []byte{'\n'})
			var last map[string]any
			if len(lines) == 0 || json.Unmarshal(lines[len(lines)-1], &last) != nil || last["kind"] != "error" {
				t.Fatal("missing fixed terminal error")
			}
		}
	}
	if dials != 1 || raw.calls != 1 {
		t.Fatalf("socket opening/close not one-shot: %d/%d", dials, raw.calls)
	}
}

type shortOutputTest struct{}

func (shortOutputTest) Write([]byte) (int, error) { return 0, nil }

func TestDetachedScalarsAndOutputBudgets(t *testing.T) {
	raw := [][]byte{[]byte("aervium_runtime"), []byte("t"), []byte("t"), []byte("t"), []byte("1")}
	values, err := convert(raw, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw[0][0] = 'X'
	raw[4][0] = '9'
	if values[0] != "aervium_runtime" || values[4] != int64(1) {
		t.Fatal("driver buffers retained")
	}
	raw[0] = nil
	if values, err := convert(raw, 1); err != nil || values[0] != nil {
		t.Fatal("NULL coerced")
	}
	raw[1] = nil
	if values, err := convert(raw, 1); err == nil || values != nil {
		t.Fatal("NULL bool accepted")
	}
	var b bytes.Buffer
	o := output{w: &b}
	for i := 0; i < 32; i++ {
		if o.emit(map[string]any{"kind": "end"}) != nil {
			t.Fatal("frame cap too small")
		}
	}
	before := b.Len()
	if o.emit(map[string]any{"kind": "end"}) == nil || b.Len() != before {
		t.Fatal("frame cap bypass")
	}
	o = output{w: &b, bytes: 16384 - len("{\"kind\":\"end\"}\n")}
	if o.emit(map[string]any{"kind": "end"}) != nil {
		t.Fatal("exact total")
	}
	before = b.Len()
	if o.emit(map[string]any{"kind": "end"}) == nil || b.Len() != before {
		t.Fatal("one over total")
	}
}
func TestConcurrentIndependentWorkers(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); childTest(t, "normal", "aervium_runtime", nil) }()
	}
	wg.Wait()
}
