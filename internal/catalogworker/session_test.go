// SPDX-License-Identifier: BSD-3-Clause

package catalogworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

// Independent producer: standard JSON encoding and explicitly written schemas,
// never the production parser/schema tables or catalog byte encoder.
var testColumns = [][]string{
	{"peer", "identity_equal", "target_equal", "version_equal", "target_count"},
	{"name", "superuser", "inherit", "create_role", "create_database", "login", "replication", "bypass_rls", "connection_limit", "valid_until_absent", "configuration_absent"},
	{"forbidden_membership"}, {"forbidden_setting"},
}
var testNames = []string{"aervium_bookkeeping_executor", "aervium_migrator", "aervium_runtime", "aervium_storage_owner"}

func jsonLine(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}
func transcript(t testing.TB, peer string) [][]byte {
	t.Helper()
	lines := [][]byte{jsonLine(t, map[string]any{"backend_pid": int64(4321), "kind": "ready"})}
	for q, cols := range testColumns {
		lines = append(lines, jsonLine(t, map[string]any{"columns": cols, "kind": "columns"}))
		if q == 0 {
			lines = append(lines, jsonLine(t, map[string]any{"cells": []any{peer, true, true, true, int64(1)}, "kind": "row"}))
		}
		if q == 1 {
			for _, name := range testNames {
				cells := []any{name, false, false, false, false, name == "aervium_migrator" || name == "aervium_runtime", false, false, int64(-1), true, true}
				lines = append(lines, jsonLine(t, map[string]any{"cells": cells, "kind": "row"}))
			}
		}
		lines = append(lines, []byte("{\"kind\":\"end\"}\n"))
	}
	return append(lines, []byte("{\"kind\":\"closed\"}\n"))
}

type fakeOwner struct {
	data                          []byte
	commands                      []byte
	reads, writes, finishes       int
	pid                           int64
	graceful                      bool
	finishErr, readErr, writeErr  error
	zeroRead, shortWrite, failEOF bool
	onRead                        func(context.Context)
	onFinish                      func(context.Context)
	deadlines                     []time.Time
}

func (o *fakeOwner) Read(ctx context.Context, dst []byte) (int, error) {
	o.reads++
	if o.onRead != nil {
		o.onRead(ctx)
	}
	if ctx.Err() != nil {
		return 0, errors.New("private-read-canary")
	}
	if o.zeroRead {
		return 0, nil
	}
	if len(o.data) == 0 {
		if o.failEOF {
			return 0, errors.New("private-eof-canary")
		}
		return 0, io.EOF
	}
	n := copy(dst, o.data)
	o.data = o.data[n:]
	return n, o.readErr
}
func (o *fakeOwner) Write(ctx context.Context, src []byte) (int, error) {
	o.writes++
	d, ok := ctx.Deadline()
	if !ok {
		panic("missing shared deadline")
	}
	o.deadlines = append(o.deadlines, d)
	if ctx.Err() != nil {
		return 0, errors.New("private-write-canary")
	}
	if o.shortWrite {
		return 0, nil
	}
	o.commands = append(o.commands, src...)
	return len(src), o.writeErr
}
func (o *fakeOwner) Finish(ctx context.Context, pid int64, graceful bool) error {
	o.finishes++
	o.pid = pid
	o.graceful = graceful
	if o.onFinish != nil {
		o.onFinish(ctx)
	}
	return o.finishErr
}
func attempt(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func owner(t testing.TB, peer string) *fakeOwner {
	t.Helper()
	return &fakeOwner{data: bytes.Join(transcript(t, peer), nil)}
}
func newSession(t testing.TB, ctx context.Context, o Owner) *Session {
	t.Helper()
	s, err := New(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func noArtifact(t testing.TB, ctx context.Context, s *Session, peer string) error {
	t.Helper()
	result, err := catalogroles.Collect(ctx, peer, s)
	if err == nil || result.Bytes != nil || result.SHA256 != [32]byte{} {
		t.Fatalf("error must have zero artifact: %v", err)
	}
	if strings.Contains(err.Error(), "canary") {
		t.Fatal("raw error leaked")
	}
	return err
}

func TestBothPeersCollectorGolden(t *testing.T) {
	for _, peer := range []string{"aervium_runtime", "aervium_migrator"} {
		t.Run(peer, func(t *testing.T) {
			ctx := attempt(t)
			o := owner(t, peer)
			s := newSession(t, ctx, o)
			result, err := catalogroles.Collect(ctx, peer, s)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Bytes) != 1005 || hex.EncodeToString(result.SHA256[:]) != "fb19ef76b9cd0d3ea43d0736bcdde7aa6de4db415d69483b418e6d36f100322d" || sha256.Sum256(result.Bytes) != result.SHA256 {
				t.Fatal("admitted artifact changed")
			}
			if string(o.commands) != "0123C" || o.finishes != 1 || !o.graceful || o.pid != 4321 || len(o.data) != 0 {
				t.Fatal("normal protocol/cleanup incomplete")
			}
			original, _ := ctx.Deadline()
			for _, d := range o.deadlines {
				if d != original {
					t.Fatal("deadline renewed")
				}
			}
			copySession := *s
			if copySession.Close() != nil || s.Close() != nil || o.finishes != 1 {
				t.Fatal("close not shared/idempotent")
			}
			q, _ := catalogroles.QueryText(0)
			if rows, err := copySession.Query(ctx, q); err == nil || rows != nil || o.writes != 5 {
				t.Fatal("closed session revived")
			}
		})
	}
}

func TestExactFrameGrammarAndTypes(t *testing.T) {
	valid := []struct {
		q int
		b string
	}{
		{0, "{\"backend_pid\":1,\"kind\":\"ready\"}\n"}, {0, "{\"backend_pid\":2147483647,\"kind\":\"ready\"}\n"},
		{0, "{\"cells\":[null,true,false,true,-9223372036854775808],\"kind\":\"row\"}\n"},
		{0, "{\"cells\":[\"aervium_runtime\",true,true,true,9223372036854775807],\"kind\":\"row\"}\n"},
		{1, "{\"cells\":[null,false,false,false,false,true,false,false,-2147483648,true,true],\"kind\":\"row\"}\n"},
		{1, "{\"cells\":[\"aervium_runtime\",false,false,false,false,true,false,false,2147483647,true,true],\"kind\":\"row\"}\n"},
		{2, "{\"cells\":[true],\"kind\":\"row\"}\n"}, {3, "{\"cells\":[false],\"kind\":\"row\"}\n"},
		{0, "{\"code\":\"observation\",\"kind\":\"error\"}\n"}, {0, "{\"code\":\"query\",\"kind\":\"error\"}\n"}, {0, "{\"code\":\"cleanup\",\"kind\":\"error\"}\n"},
		{0, "{\"kind\":\"end\"}\n"}, {0, "{\"kind\":\"closed\"}\n"},
	}
	for _, v := range valid {
		if _, err := parse([]byte(v.b), v.q); err != nil {
			t.Fatalf("valid frame rejected: %v", err)
		}
	}
	for q, cols := range testColumns {
		if _, err := parse(jsonLine(t, map[string]any{"columns": cols, "kind": "columns"}), q); err != nil {
			t.Fatal(err)
		}
	}
	bad := []string{
		"", "null\n", "[]\n", "{}\n", "{\"kind\":null}\n", "{\"kind\":\"canary\"}\n",
		"{\"kind\":\"end\",\"kind\":\"end\"}\n", "{\"kind\":\"end\",\"x\":null}\n",
		"{\"kind\": \"end\"}\n", "{\"kind\":\"end\"}", "{\"kind\":\"end\"}\r\n", "{\"kind\":\"end\"}\n\n",
		"{\"kind\":\"ready\",\"backend_pid\":1}\n", "{\"backend_pid\":0,\"kind\":\"ready\"}\n",
		"{\"backend_pid\":-1,\"kind\":\"ready\"}\n", "{\"backend_pid\":2147483648,\"kind\":\"ready\"}\n",
		"{\"backend_pid\":\"1\",\"kind\":\"ready\"}\n", "{\"backend_pid\":1.0,\"kind\":\"ready\"}\n",
		"{\"backend_pid\":-0,\"kind\":\"ready\"}\n", "{\"backend_pid\":1e0,\"kind\":\"ready\"}\n",
		"{\"code\":\"private-canary\",\"kind\":\"error\"}\n", "{\"kind\":\"error\"}\n",
		"{\"cells\":[\"private-canary\",true,true,true,1],\"kind\":\"row\"}\n",
		"{\"cells\":[\"aervium_runtime\",null,true,true,1],\"kind\":\"row\"}\n",
		"{\"cells\":[\"aervium_runtime\",1,true,true,1],\"kind\":\"row\"}\n",
		"{\"cells\":[\"aervium_runtime\",true,true,true,\"1\"],\"kind\":\"row\"}\n",
		"{\"cells\":[\"aervium_runtime\",true,true,true,9223372036854775808],\"kind\":\"row\"}\n",
		"{\"cells\":null,\"kind\":\"row\"}\n", "{\"cells\":[],\"kind\":\"row\"}\n",
		"{\"columns\":[\"peer\"],\"kind\":\"columns\"}\n",
		"{\"cells\":[[[true]]],\"kind\":\"row\"}\n",
	}
	for i, b := range bad {
		if f, err := parse([]byte(b), 0); err == nil || f.kind != "" {
			t.Fatalf("invalid frame %d accepted", i)
		}
	}
	for _, n := range []string{"-2147483649", "2147483648"} {
		b := "{\"cells\":[null,false,false,false,false,true,false,false," + n + ",true,true],\"kind\":\"row\"}\n"
		if _, err := parse([]byte(b), 1); err == nil {
			t.Fatal("int4 overflow accepted")
		}
	}
}

func TestLineAndLifetimeBounds(t *testing.T) {
	ctx := attempt(t)
	for _, n := range []int{4095, 4096, 4097} {
		o := &fakeOwner{data: append(bytes.Repeat([]byte{'x'}, n-1), '\n')}
		r := input{}
		b, err := r.line(ctx, o)
		if (err == nil) != (n <= 4096) || len(b) > 4096 || o.reads > 4096 {
			t.Fatal("frame boundary")
		}
	}
	for _, n := range []int{16383, 16384, 16385} {
		r := input{}
		o := &fakeOwner{}
		for i := 0; i < 3; i++ {
			o.data = append(bytes.Repeat([]byte{'x'}, 4095), '\n')
			if _, err := r.line(ctx, o); err != nil {
				t.Fatal(err)
			}
		}
		o.data = append(bytes.Repeat([]byte{'x'}, n-3*4096-1), '\n')
		_, err := r.line(ctx, o)
		if (err == nil) != (n <= 16384) || r.bytes > 16384 || o.reads > 16384 {
			t.Fatal("total boundary")
		}
	}
	r := input{}
	o := &fakeOwner{data: bytes.Repeat([]byte{'\n'}, 33)}
	for i := 0; i < 32; i++ {
		if _, err := r.line(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	before := o.reads
	if _, err := r.line(ctx, o); err == nil || o.reads != before {
		t.Fatal("33rd frame read")
	}
	for _, mode := range []string{"zero", "bytes-and-error", "truncated"} {
		o := &fakeOwner{data: []byte("x")}
		if mode == "zero" {
			o.zeroRead = true
		}
		if mode == "bytes-and-error" {
			o.readErr = errors.New("private-canary")
		}
		r := input{}
		if b, err := r.line(ctx, o); err == nil || b != nil {
			t.Fatal("partial output accepted")
		}
	}
}

func TestEveryTruncationAndUnsolicitedFrame(t *testing.T) {
	full := bytes.Join(transcript(t, "aervium_runtime"), nil)
	for n := 0; n < len(full); n++ {
		ctx := attempt(t)
		o := &fakeOwner{data: append([]byte(nil), full[:n]...)}
		s, err := New(ctx, o)
		if err != nil {
			if s == nil || s.Close() != catalogroles.ErrCleanup {
				t.Fatal("lost partial owner")
			}
		} else {
			noArtifact(t, ctx, s, "aervium_runtime")
		}
		if o.finishes != 1 {
			t.Fatal("cleanup not requested once")
		}
	}
	lines := transcript(t, "aervium_runtime")
	for i := range lines {
		for _, replacement := range [][]byte{[]byte("{\"kind\":\"closed\"}\n"), []byte("{\"backend_pid\":9,\"kind\":\"ready\"}\n")} {
			if bytes.Equal(lines[i], replacement) || (i == 0 && bytes.Contains(replacement, []byte("ready"))) || (i == len(lines)-1 && bytes.Contains(replacement, []byte("closed"))) {
				continue
			}
			copyLines := append([][]byte(nil), lines...)
			copyLines[i] = replacement
			ctx := attempt(t)
			o := &fakeOwner{data: bytes.Join(copyLines, nil)}
			s, err := New(ctx, o)
			if err != nil {
				s.Close()
			} else {
				noArtifact(t, ctx, s, "aervium_runtime")
			}
			if o.graceful {
				t.Fatal("unsolicited phase admitted")
			}
		}
	}
}

func TestCommandOrderPartialRowsAndTerminalCopies(t *testing.T) {
	for _, mode := range []string{"altered", "next", "replay", "active", "short-write", "write-error"} {
		ctx := attempt(t)
		o := owner(t, "aervium_runtime")
		s := newSession(t, ctx, o)
		copied := *s
		q0, _ := catalogroles.QueryText(0)
		q1, _ := catalogroles.QueryText(1)
		if mode == "replay" || mode == "active" {
			r, err := s.Query(ctx, q0)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "replay" {
				if r.Close() != nil {
					t.Fatal("drain")
				}
			}
		}
		q := q0
		if mode == "altered" {
			q += " "
		}
		if mode == "next" {
			q = q1
		}
		if mode == "short-write" {
			o.shortWrite = true
		}
		if mode == "write-error" {
			o.writeErr = errors.New("private-canary")
		}
		rows, err := copied.Query(ctx, q)
		if err == nil {
			t.Fatal("invalid query accepted")
		}
		if rows != nil {
			rows.Close()
		}
		writes := o.writes
		if _, err := s.Query(ctx, q0); err == nil || o.writes != writes {
			t.Fatal("copied owner revived")
		}
		if s.Close() != catalogroles.ErrCleanup || copied.Close() != catalogroles.ErrCleanup || o.finishes != 1 || o.graceful {
			t.Fatal("terminal close")
		}
	}
	ctx := attempt(t)
	o := owner(t, "aervium_runtime")
	s := newSession(t, ctx, o)
	q, _ := catalogroles.QueryText(0)
	r, err := s.Query(ctx, q)
	if err != nil || r == nil {
		t.Fatal(err)
	}
	cols, _ := r.Columns()
	cols[0] = "canary"
	again, _ := r.Columns()
	if again[0] != "peer" {
		t.Fatal("columns aliased")
	}
	if !r.Next() {
		t.Fatal("missing row")
	}
	var values [5]any
	dst := make([]any, 5)
	for i := range dst {
		dst[i] = &values[i]
	}
	if r.Scan(dst...) != nil || values[4] != int64(1) {
		t.Fatal("typed scan")
	}
	firstClose, secondClose := r.Close(), r.Close()
	if firstClose != nil || secondClose != nil || r.Err() != nil {
		t.Fatal("bounded drain")
	}
	if values[0] != "aervium_runtime" {
		t.Fatal("detached scalar overwritten")
	}
	if s.Close() != catalogroles.ErrCleanup || o.graceful {
		t.Fatal("early close admitted")
	}
	for _, index := range []int{-1, 4, 99} {
		if q, ok := catalogroles.QueryText(index); ok || q != "" {
			t.Fatal("extra query accessor")
		}
	}
}

func TestRowsFailuresAndSemanticDenials(t *testing.T) {
	for _, mode := range []string{"columns", "row-types", "missing", "extra", "null-name", "forbidden", "worker-error", "scan-destination"} {
		ctx := attempt(t)
		lines := transcript(t, "aervium_runtime")
		switch mode {
		case "columns":
			lines[1] = []byte("{\"columns\":[\"canary\"],\"kind\":\"columns\"}\n")
		case "row-types":
			lines[2] = []byte("{\"cells\":[\"aervium_runtime\",\"true\",true,true,1],\"kind\":\"row\"}\n")
		case "missing":
			lines = append(lines[:2], lines[3:]...)
		case "extra":
			lines = append(lines[:3], append([][]byte{lines[2]}, lines[3:]...)...)
		case "null-name":
			lines[5] = bytes.Replace(lines[5], []byte("\"aervium_bookkeeping_executor\""), []byte("null"), 1)
		case "forbidden":
			lines = append(lines[:11], append([][]byte{[]byte("{\"cells\":[true],\"kind\":\"row\"}\n")}, lines[11:]...)...)
		case "worker-error":
			lines[2] = []byte("{\"code\":\"query\",\"kind\":\"error\"}\n")
		}
		o := &fakeOwner{data: bytes.Join(lines, nil)}
		s := newSession(t, ctx, o)
		if mode == "scan-destination" {
			q, _ := catalogroles.QueryText(0)
			r, err := s.Query(ctx, q)
			if err != nil || !r.Next() {
				t.Fatal(err)
			}
			var first any = "unchanged"
			dst := []any{&first, new(any), new(any), new(any), new(int64)}
			if r.Scan(dst...) == nil || first != "unchanged" {
				t.Fatal("partial scan wrote memory")
			}
			r.Close()
			s.Close()
		} else {
			noArtifact(t, ctx, s, "aervium_runtime")
		}
		if o.finishes != 1 {
			t.Fatal("cleanup not owned")
		}
	}
	// Underlying driver row limit includes one extra rejection row. The adapter
	// must enforce its independent cap even if a caller drains without Scan.
	for q, capRows := range []int{2, 5, 1, 1} {
		for _, extra := range []bool{false, true} {
			ctx := attempt(t)
			o := owner(t, "aervium_runtime")
			s := newSession(t, ctx, o)
			st := s.state
			st.query = q
			st.input = input{}
			cells := []any{true}
			if q == 0 {
				cells = []any{"aervium_runtime", true, true, true, int64(1)}
			}
			if q == 1 {
				cells = []any{"aervium_runtime", false, false, false, false, true, false, false, int64(-1), true, true}
			}
			o.data = jsonLine(t, map[string]any{"columns": testColumns[q], "kind": "columns"})
			count := capRows
			if extra {
				count++
			}
			for i := 0; i < count; i++ {
				o.data = append(o.data, jsonLine(t, map[string]any{"cells": cells, "kind": "row"})...)
			}
			o.data = append(o.data, []byte("{\"kind\":\"end\"}\n")...)
			text, _ := catalogroles.QueryText(q)
			r, err := s.Query(ctx, text)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); (err != nil) != extra {
				t.Fatal("row cap boundary")
			}
			s.Close()
		}
	}
}

func TestCleanupEvidenceAndStickyFailure(t *testing.T) {
	for _, mode := range []string{"owner-failure", "trailer", "eof-error", "missing-close", "late-finish"} {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		o := owner(t, "aervium_runtime")
		if mode == "owner-failure" {
			o.finishErr = errors.New("private-cleanup-canary")
		}
		if mode == "trailer" {
			o.data = append(o.data, 'x')
		}
		if mode == "eof-error" {
			o.failEOF = true
		}
		if mode == "missing-close" {
			o.data = bytes.TrimSuffix(o.data, []byte("{\"kind\":\"closed\"}\n"))
		}
		if mode == "late-finish" {
			o.onFinish = func(context.Context) { cancel() }
		}
		s := newSession(t, ctx, o)
		if noArtifact(t, ctx, s, "aervium_runtime") != catalogroles.ErrCleanup {
			t.Fatal("cleanup did not override")
		}
		o.finishErr = nil
		copySession := *s
		if copySession.Close() != catalogroles.ErrCleanup || o.finishes != 1 || copySession.state.owner != o {
			t.Fatal("lost sticky uncertainty/custody")
		}
		cancel()
	}
	ctx := attempt(t)
	o := owner(t, "aervium_runtime")
	o.finishErr = errors.New("private-uncertain-canary")
	started := make(chan struct{})
	release := make(chan struct{})
	o.onFinish = func(context.Context) { close(started); <-release }
	s := newSession(t, ctx, o)
	done := make(chan error, 1)
	go func() {
		result, err := catalogroles.Collect(ctx, "aervium_runtime", s)
		if result.Bytes != nil || result.SHA256 != [32]byte{} {
			done <- errors.New("partial artifact")
			return
		}
		done <- err
	}()
	<-started
	copySession := *s
	second := make(chan error, 1)
	go func() { second <- copySession.Close() }()
	select {
	case <-done:
		t.Fatal("collector released live cleanup")
	case <-second:
		t.Fatal("copied Close released live cleanup")
	default:
	}
	close(release)
	if <-done != catalogroles.ErrCleanup {
		t.Fatal("collector cleanup result")
	}
	if <-second != catalogroles.ErrCleanup || o.finishes != 1 {
		t.Fatal("owner not joined exactly once")
	}
}

func TestOriginalAndEarlierDeadlines(t *testing.T) {
	for _, mode := range []string{"startup", "query", "row", "close", "earlier"} {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		o := owner(t, "aervium_runtime")
		if mode == "startup" {
			o.onRead = func(context.Context) { cancel() }
		}
		s, err := New(ctx, o)
		if mode == "startup" {
			if err == nil || s.Close() != catalogroles.ErrCleanup || o.writes != 0 {
				t.Fatal("startup cancellation")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		q, _ := catalogroles.QueryText(0)
		if mode == "query" {
			cancel()
			if _, err := s.Query(ctx, q); err == nil || o.writes != 0 {
				t.Fatal("canceled query")
			}
		} else {
			queryCtx := ctx
			var stop context.CancelFunc
			if mode == "earlier" {
				queryCtx, stop = context.WithTimeout(ctx, 50*time.Millisecond)
				defer stop()
			}
			r, err := s.Query(queryCtx, q)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "earlier" {
				d, _ := queryCtx.Deadline()
				actual, _ := s.state.ctx.Deadline()
				if actual != d || o.deadlines[0] != d {
					t.Fatal("earlier deadline lost")
				}
				stop()
			} else {
				cancel()
			}
			if mode == "row" && r.Next() {
				t.Fatal("late row")
			}
		}
		if s.Close() != catalogroles.ErrCleanup || o.finishes != 1 {
			t.Fatal("cancellation cleanup")
		}
		cancel()
	}
	for _, mode := range []string{"nil", "no-deadline", "long", "canceled"} {
		o := owner(t, "aervium_runtime")
		var ctx context.Context
		switch mode {
		case "no-deadline":
			ctx = context.Background()
		case "long":
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
		case "canceled":
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.Background(), time.Second)
			cancel()
		}
		s, err := New(ctx, o)
		if err == nil || s == nil || o.reads != 0 || o.writes != 0 || s.Close() != catalogroles.ErrCleanup || o.finishes != 1 {
			t.Fatal("invalid attempt acquired transport")
		}
	}
	if s, err := New(attempt(t), nil); err == nil || s != nil {
		t.Fatal("nil owner")
	}
}

func TestIndependentConcurrentOwners(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := attempt(t)
			o := owner(t, "aervium_runtime")
			s := newSession(t, ctx, o)
			if _, err := catalogroles.Collect(ctx, "aervium_runtime", s); err != nil {
				t.Error(err)
				return
			}
			var closers sync.WaitGroup
			for j := 0; j < 4; j++ {
				copied := *s
				closers.Add(1)
				go func() {
					defer closers.Done()
					if copied.Close() != nil {
						t.Error("close")
					}
				}()
			}
			closers.Wait()
			if o.finishes != 1 || !reflect.DeepEqual(o.commands, []byte("0123C")) {
				t.Error("owner cross-talk")
			}
		}()
	}
	wg.Wait()
}

func TestCanceledBlockedIOAndJoinedWatches(t *testing.T) {
	for _, timer := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		t.Cleanup(cancel)
		o := owner(t, "aervium_runtime")
		s := newSession(t, ctx, o)
		queryCtx := ctx
		if timer {
			var stop context.CancelFunc
			queryCtx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
			t.Cleanup(stop)
		}
		started := make(chan struct{})
		o.onRead = func(c context.Context) { close(started); <-c.Done() }
		result := make(chan error, 1)
		q, _ := catalogroles.QueryText(0)
		go func() {
			rows, err := s.Query(queryCtx, q)
			if rows != nil {
				rows.Close()
			}
			result <- err
		}()
		<-started
		closed := make(chan error, 4)
		for i := 0; i < 4; i++ {
			copied := *s
			go func() { closed <- copied.Close() }()
		}
		if !timer {
			cancel()
		}
		if <-result == nil {
			t.Fatal("blocked read survived cancellation")
		}
		for i := 0; i < 4; i++ {
			if <-closed != catalogroles.ErrCleanup {
				t.Fatal("early cleanup result")
			}
		}
		if o.finishes != 1 || o.graceful || s.state.owner != o {
			t.Fatal("lost exclusive owner")
		}
		for _, w := range s.state.watches {
			select {
			case <-w.done:
			default:
				t.Fatal("cancellation callback not joined")
			}
		}
	}
}

func FuzzPrivateFrames(f *testing.F) {
	for _, b := range [][]byte{[]byte("{\"backend_pid\":1,\"kind\":\"ready\"}\n"), []byte("{\"cells\":[true],\"kind\":\"row\"}\n"), []byte("{\"kind\":\"end\"}\n"), []byte("{\"kind\":\"end\",\"kind\":\"closed\"}\n")} {
		f.Add(b, byte(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, q byte) {
		if len(data) > 4097 {
			return
		}
		query := int(q%6) - 1
		frame, err := parse(data, query)
		if err != nil {
			if err != catalogroles.ErrObservation || frame.kind != "" {
				t.Fatal("partial/redacted error")
			}
			return
		}
		// Independent decode/re-encode oracle: accepted bytes are canonical JSON,
		// with exact shape and no fractions/exponents or extra/duplicate fields.
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var obj map[string]any
		if dec.Decode(&obj) != nil {
			t.Fatal("accepted undecodable")
		}
		reencoded, e := json.Marshal(obj)
		if e != nil || !bytes.Equal(append(reencoded, '\n'), data) {
			t.Fatal("noncanonical acceptance")
		}
		kind, ok := obj["kind"].(string)
		if !ok || kind != frame.kind {
			t.Fatal("kind")
		}
		keyCount := 1
		if kind == "row" || kind == "columns" || kind == "ready" || kind == "error" {
			keyCount = 2
		}
		if len(obj) != keyCount {
			t.Fatal("extra key")
		}
		if (kind == "row" || kind == "columns") && (query < 0 || query > 3) {
			t.Fatal("query scope")
		}
	})
}
