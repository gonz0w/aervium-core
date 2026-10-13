package catalogwire

import (
	"bytes"
	"encoding/binary"
	"io"
	"strconv"
	"testing"
)

// Fixtures are encoded independently: no production shape, sequence, parser or
// serializer is used to build the expected stream.
type column struct {
	name string
	oid  uint32
}

var fixtureColumns = [][]column{
	{{"read_only", 16}, {"repeatable_read", 16}, {"client_encoding", 16}, {"standard_strings", 16}, {"search_path", 16}, {"timezone", 16}, {"datestyle", 16}, {"statement_timeout", 16}, {"lock_timeout", 16}},
	{{"peer", 25}, {"identity_equal", 16}, {"target_equal", 16}, {"version_equal", 16}, {"target_count", 20}},
	{{"name", 25}, {"superuser", 16}, {"inherit", 16}, {"create_role", 16}, {"create_database", 16}, {"login", 16}, {"replication", 16}, {"bypass_rls", 16}, {"connection_limit", 23}, {"valid_until_absent", 16}, {"configuration_absent", 16}},
	{{"forbidden_membership", 16}}, {{"forbidden_setting", 16}},
}

func packet(kind byte, body []byte) []byte {
	out := []byte{kind}
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)+4))
	return append(out, body...)
}
func desc(cs []column) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(cs)))
	for _, c := range cs {
		b = append(b, []byte(c.name)...)
		b = append(b, 0)
		b = binary.BigEndian.AppendUint32(b, 1260)
		b = binary.BigEndian.AppendUint16(b, 1)
		b = binary.BigEndian.AppendUint32(b, c.oid)
		b = binary.BigEndian.AppendUint16(b, 0xffff)
		b = binary.BigEndian.AppendUint32(b, 0xffffffff)
		b = binary.BigEndian.AppendUint16(b, 0)
	}
	return packet('T', b)
}
func cells(vs ...string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(vs)))
	for _, v := range vs {
		if v == "NULL" {
			b = binary.BigEndian.AppendUint32(b, 0xffffffff)
		} else {
			b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
			b = append(b, []byte(v)...)
		}
	}
	return packet('D', b)
}

type fixture struct {
	frames [][]byte
	index  map[string]int
}

func (f *fixture) add(name string, b []byte) {
	f.index[name] = len(f.frames)
	f.frames = append(f.frames, b)
}
func (f fixture) bytes() []byte { return bytes.Join(f.frames, nil) }
func cleanFixture(peer string) fixture {
	f := fixture{index: map[string]int{}}
	f.add("auth", packet('R', []byte{0, 0, 0, 0}))
	f.add("status", packet('S', []byte("server_version\x0018.6\x00")))
	f.add("key", packet('K', []byte{0, 0, 0, 42, 0, 0, 0, 0}))
	f.add("startup-ready", packet('Z', []byte{'I'}))
	f.add("set-idle-1", packet('C', []byte("SET\x00")))
	f.add("set-idle-2", packet('C', []byte("SET\x00")))
	f.add("idle-ready", packet('Z', []byte{'I'}))
	f.add("begin", packet('C', []byte("BEGIN\x00")))
	f.add("begin-ready", packet('Z', []byte{'T'}))
	rows := [][][]string{{{"t", "t", "t", "t", "t", "t", "t", "t", "t"}}, {{peer, "t", "t", "t", "1"}},
		{{"aervium_bookkeeping_executor", "f", "f", "f", "f", "f", "f", "f", "-1", "t", "t"}, {"aervium_migrator", "f", "f", "f", "f", "t", "f", "f", "-1", "t", "t"}, {"aervium_runtime", "f", "f", "f", "f", "t", "f", "f", "-1", "t", "t"}, {"aervium_storage_owner", "f", "f", "f", "f", "f", "f", "f", "-1", "t", "t"}}, nil, nil}
	for i, cs := range fixtureColumns {
		name := strconv.Itoa(i)
		f.add(name+"-set1", packet('C', []byte("SET\x00")))
		f.add(name+"-set2", packet('C', []byte("SET\x00")))
		f.add(name+"-set-ready", packet('Z', []byte{'T'}))
		f.add(name+"-desc", desc(cs))
		for j, vs := range rows[i] {
			f.add(name+"-row"+strconv.Itoa(j), cells(vs...))
		}
		f.add(name+"-select", packet('C', []byte("SELECT "+strconv.Itoa(len(rows[i]))+"\x00")))
		f.add(name+"-ready", packet('Z', []byte{'T'}))
	}
	f.add("rollback-set1", packet('C', []byte("SET\x00")))
	f.add("rollback-set2", packet('C', []byte("SET\x00")))
	f.add("rollback-set-ready", packet('Z', []byte{'T'}))
	f.add("rollback", packet('C', []byte("ROLLBACK\x00")))
	f.add("rollback-ready", packet('Z', []byte{'I'}))
	return f
}

type fragments struct {
	r    io.Reader
	size int
}

func (f fragments) Read(b []byte) (int, error) {
	if len(b) > f.size {
		b = b[:f.size]
	}
	return f.r.Read(b)
}
func TestIndependentNormalStream(t *testing.T) {
	for _, peer := range []string{"aervium_runtime", "aervium_migrator"} {
		expected := cleanFixture(peer).bytes()
		for _, n := range []int{1, 2, 3, 5, 7, 64, 8197} {
			r := NewReader(fragments{bytes.NewReader(expected), n})
			actual, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(actual, expected) || !r.Complete() {
				t.Fatalf("%s fragment %d: %v", peer, n, err)
			}
		}
	}
}
func TestRejectsBeforeForwardingMalformedFrame(t *testing.T) {
	mutations := map[string]struct {
		at     string
		change func([]byte) []byte
	}{
		"authentication":    {"auth", func(b []byte) []byte { b[8] = 3; return b }},
		"zero-pid":          {"key", func(b []byte) []byte { clear(b[5:9]); return b }},
		"wrong-state":       {"startup-ready", func(b []byte) []byte { b[5] = 'T'; return b }},
		"setup-tag":         {"begin", func([]byte) []byte { return packet('C', []byte("COMMIT\x00")) }},
		"missing-set":       {"set-idle-2", func([]byte) []byte { return packet('Z', []byte{'I'}) }},
		"count-allocation":  {"2-row0", func(b []byte) []byte { b[5] = 255; b[6] = 255; return b }},
		"description-count": {"2-desc", func(b []byte) []byte { b[5] = 255; b[6] = 255; return b }},
		"field-oid": {"2-desc", func(b []byte) []byte {
			at := bytes.Index(b, []byte("connection_limit\x00")) + len("connection_limit\x00") + 6
			binary.BigEndian.PutUint32(b[at:at+4], 20)
			return b
		}},
		"format-code":      {"1-desc", func(b []byte) []byte { at := 5 + 2 + len("peer\x00") + 16; b[at+1] = 1; return b }},
		"unknown-name":     {"2-row0", func(b []byte) []byte { b[11] = 'X'; return b }},
		"bool-encoding":    {"0-row0", func(b []byte) []byte { b[11] = '1'; return b }},
		"negative-length":  {"2-row0", func(b []byte) []byte { binary.BigEndian.PutUint32(b[7:11], 0xfffffffe); return b }},
		"trailing-body":    {"2-row0", func(b []byte) []byte { return packet('D', append(b[5:], 0)) }},
		"binary-int":       {"1-row0", func([]byte) []byte { return cells("aervium_runtime", "t", "t", "t", "01") }},
		"null-bool":        {"0-row0", func([]byte) []byte { return cells("NULL", "t", "t", "t", "t", "t", "t", "t", "t") }},
		"count-tag":        {"2-select", func([]byte) []byte { return packet('C', []byte("SELECT 3\x00")) }},
		"error-canary":     {"auth", func([]byte) []byte { return packet('E', []byte("MPRIVATE_ERROR_CANARY\x00\x00")) }},
		"notice-canary":    {"status", func([]byte) []byte { return packet('N', []byte("MPRIVATE_NOTICE_CANARY\x00\x00")) }},
		"copy":             {"auth", func([]byte) []byte { return packet('G', nil) }},
		"unknown-message":  {"auth", func([]byte) []byte { return packet('?', nil) }},
		"malformed-status": {"status", func([]byte) []byte { return packet('S', []byte("key\x00value\x00extra")) }},
		"rollback-state":   {"rollback-ready", func(b []byte) []byte { b[5] = 'T'; return b }},
	}
	for name, m := range mutations {
		t.Run(name, func(t *testing.T) {
			f := cleanFixture("aervium_runtime")
			i := f.index[m.at]
			prefix := bytes.Join(f.frames[:i], nil)
			f.frames[i] = m.change(bytes.Clone(f.frames[i]))
			r := NewReader(bytes.NewReader(f.bytes()))
			actual, err := io.ReadAll(r)
			if err != ErrWire || !bytes.Equal(actual, prefix) || r.Complete() {
				t.Fatal("rejected frame escaped or accepted")
			}
			if n, e := r.Read(make([]byte, 64)); n != 0 || e != ErrWire {
				t.Fatal("failure not sticky")
			}
		})
	}
}
func TestStructuralLimitsAndShortDelivery(t *testing.T) {
	normal := cleanFixture("aervium_runtime").bytes()
	for i := 0; i < len(normal); i++ {
		r := NewReader(bytes.NewReader(normal[:i]))
		_, e := io.ReadAll(r)
		if e != ErrWire || r.Complete() {
			t.Fatalf("accepted truncation %d", i)
		}
	}
	for _, length := range []uint32{0, 3, 8197, 0xffffffff, 0x80000000} {
		header := []byte{'R', 0, 0, 0, 0}
		binary.BigEndian.PutUint32(header[1:], length)
		actual, e := io.ReadAll(NewReader(bytes.NewReader(header)))
		if e != ErrWire || len(actual) != 0 {
			t.Fatal("bad header delivered")
		}
	}
	f := cleanFixture("aervium_runtime")
	i := f.index["status"]
	large := packet('S', append(append([]byte("x\x00"), bytes.Repeat([]byte{'v'}, BodyBytes-3)...), 0))
	f.frames[i] = large
	r := NewReader(bytes.NewReader(f.bytes()))
	_, e := io.ReadAll(r)
	if e != nil {
		t.Fatal("inclusive body limit", e)
	}
	f.frames[i] = packet('S', append(large[5:], 0))
	actual, e := io.ReadAll(NewReader(bytes.NewReader(f.bytes())))
	if e != ErrWire || !bytes.Equal(actual, f.frames[0]) {
		t.Fatal("one-over body forwarded")
	}
	r = NewReader(bytes.NewReader(append(normal, 1)))
	_, e = io.ReadAll(r)
	if e != ErrWire || r.Complete() {
		t.Fatal("trailing frame accepted")
	}
	if n, e := NewReader(nil).Read(make([]byte, 1)); n != 0 || e != ErrWire {
		t.Fatal("nil source")
	}
}
func TestFrameAndRowCountBoundaries(t *testing.T) {
	f := cleanFixture("aervium_runtime")
	// Reach exactly 1024 frames with bounded startup status frames.
	count := Frames - len(f.frames)
	status := packet('S', []byte("x\x00y\x00"))
	extra := make([][]byte, count)
	for i := range extra {
		extra[i] = status
	}
	out := append([][]byte{f.frames[0]}, extra...)
	out = append(out, f.frames[1:]...)
	if _, e := io.ReadAll(NewReader(bytes.NewReader(bytes.Join(out, nil)))); e != nil {
		t.Fatal("inclusive frame count", e)
	}
	out = append([][]byte{f.frames[0], status}, out[1:]...)
	if _, e := io.ReadAll(NewReader(bytes.NewReader(bytes.Join(out, nil)))); e != ErrWire {
		t.Fatal("one-over frame count")
	}
	// Any observed sixth role row fails before delivery; fifth is allowed for the
	// semantic mapper to reject overflow independently.
	for _, n := range []int{5, 6} {
		f = cleanFixture("aervium_runtime")
		at := f.index["2-select"]
		rows := [][]byte{f.frames[f.index["2-row0"]]}
		if n == 6 {
			rows = append(rows, rows[0])
		}
		frames := append([][]byte{}, f.frames[:at]...)
		frames = append(frames, rows...)
		frames = append(frames, packet('C', []byte("SELECT "+strconv.Itoa(n)+"\x00")))
		frames = append(frames, f.frames[at+1:]...)
		_, e := io.ReadAll(NewReader(bytes.NewReader(bytes.Join(frames, nil))))
		if (n == 5 && e != nil) || (n == 6 && e != ErrWire) {
			t.Fatalf("row count %d: %v", n, e)
		}
	}
}
func TestReaderErrorDoesNotHideLastBytes(t *testing.T) {
	source := &lastError{bytes: packet('R', []byte{0, 0, 0, 0})}
	b, e := io.ReadAll(NewReader(source))
	if e != ErrWire || len(b) != 0 {
		t.Fatal("underlying error hidden")
	}
}

type lastError struct{ bytes []byte }

func (r *lastError) Read(b []byte) (int, error) {
	n := copy(b, r.bytes)
	r.bytes = r.bytes[n:]
	return n, io.ErrUnexpectedEOF
}
func FuzzResponseFrames(f *testing.F) {
	f.Add(cleanFixture("aervium_runtime").bytes(), uint8(1))
	f.Add(cleanFixture("aervium_migrator").bytes(), uint8(7))
	f.Add([]byte{'D', 0, 0, 0, 6, 255, 255}, uint8(3))
	f.Add([]byte{'R', 255, 255, 255, 255}, uint8(1))
	f.Fuzz(func(t *testing.T, input []byte, chunk uint8) {
		if len(input) > ReceiveBytes+1 {
			input = input[:ReceiveBytes+1]
		}
		r := NewReader(fragments{bytes.NewReader(input), int(chunk) + 1})
		out, e := io.ReadAll(r)
		if len(out) > ReceiveBytes || !bytes.HasPrefix(input, out) {
			t.Fatal("unbounded or invented bytes")
		}
		checkForwardedFields(t, out)
		if e != nil && e != ErrWire {
			t.Fatal("unredacted error")
		}
		if e == nil && !r.Complete() {
			t.Fatal("incomplete success")
		}
		if e == ErrWire {
			if n, err := r.Read(make([]byte, 5)); n != 0 || err != ErrWire {
				t.Fatal("non-sticky error")
			}
		}
	})
}

// Independent standard-library decoding oracle for every forwarded field shape.
// It uses binary.Read and NUL-delimited buffers, not the product parser helpers.
func checkForwardedFields(t *testing.T, wire []byte) {
	t.Helper()
	stream := bytes.NewBuffer(wire)
	var active []column
	for stream.Len() > 0 {
		kind, e := stream.ReadByte()
		if e != nil {
			t.Fatal(e)
		}
		var length uint32
		if binary.Read(stream, binary.BigEndian, &length) != nil || length < 4 || length > 8196 || int(length-4) > stream.Len() {
			t.Fatal("forwarded header")
		}
		body := bytes.NewBuffer(stream.Next(int(length - 4)))
		if kind != 'T' && kind != 'D' {
			continue
		}
		var count uint16
		if binary.Read(body, binary.BigEndian, &count) != nil {
			t.Fatal("forwarded field count")
		}
		if kind == 'T' {
			active = nil
			for i := 0; i < int(count); i++ {
				name, e := body.ReadString(0)
				if e != nil {
					t.Fatal(e)
				}
				var meta struct {
					Table     uint32
					Attribute uint16
					Type      uint32
					Size      int16
					Modifier  int32
					Format    uint16
				}
				if binary.Read(body, binary.BigEndian, &meta) != nil || meta.Format != 0 {
					t.Fatal("forwarded metadata")
				}
				active = append(active, column{name[:len(name)-1], meta.Type})
			}
			matched := false
			for _, cs := range fixtureColumns {
				if len(cs) != len(active) {
					continue
				}
				same := true
				for i := range cs {
					same = same && cs[i] == active[i]
				}
				matched = matched || same
			}
			if !matched {
				t.Fatal("unrecognized forwarded columns")
			}
		} else {
			if int(count) != len(active) || len(active) == 0 {
				t.Fatal("forwarded row count")
			}
			for i := 0; i < int(count); i++ {
				var length int32
				if binary.Read(body, binary.BigEndian, &length) != nil {
					t.Fatal("forwarded value length")
				}
				if length == -1 {
					if active[i].oid != 25 {
						t.Fatal("forwarded null")
					}
					continue
				}
				if length < 0 || length > 28 || int(length) > body.Len() {
					t.Fatal("forwarded value size")
				}
				v := string(body.Next(int(length)))
				switch active[i].oid {
				case 16:
					if v != "t" && v != "f" {
						t.Fatal("forwarded bool")
					}
				case 20, 23:
					bits := 64
					if active[i].oid == 23 {
						bits = 32
					}
					n, e := strconv.ParseInt(v, 10, bits)
					if e != nil || strconv.FormatInt(n, 10) != v {
						t.Fatal("forwarded integer")
					}
				case 25:
					allowed := v == "aervium_runtime" || v == "aervium_migrator"
					if active[i].name == "name" {
						allowed = allowed || v == "aervium_bookkeeping_executor" || v == "aervium_storage_owner"
					}
					if !allowed {
						t.Fatal("forwarded name")
					}
				}
			}
		}
		if body.Len() != 0 {
			t.Fatal("forwarded trailing body")
		}
	}
}

func TestQueryAndReceiveBoundaries(t *testing.T) {
	// Both denial probes forward one bounded row; only the separate semantic
	// collector decides that any such row is forbidden.
	for _, which := range []string{"3", "4"} {
		f := cleanFixture("aervium_migrator")
		at := f.index[which+"-select"]
		frames := append([][]byte{}, f.frames[:at]...)
		frames = append(frames, cells("f"), packet('C', []byte("SELECT 1\x00")))
		frames = append(frames, f.frames[at+1:]...)
		if _, e := io.ReadAll(NewReader(bytes.NewReader(bytes.Join(frames, nil)))); e != nil {
			t.Fatal("denial sentinel shape", e)
		}
	}
	for _, limit := range []string{"-2147483648", "2147483647", "-2147483649", "2147483648", "-0", "+1", "01", "1e0"} {
		f := cleanFixture("aervium_runtime")
		f.frames[f.index["2-row0"]] = cells("NULL", "f", "f", "f", "f", "f", "f", "f", limit, "t", "t")
		_, e := io.ReadAll(NewReader(bytes.NewReader(f.bytes())))
		allowed := limit == "-2147483648" || limit == "2147483647"
		if (allowed && e != nil) || (!allowed && e != ErrWire) {
			t.Fatalf("int4 %s: %v", limit, e)
		}
	}
	// Fill the complete lifetime exactly, using independently sized status frames.
	for _, extra := range []int{0, 1} {
		f := cleanFixture("aervium_runtime")
		remaining := ReceiveBytes + extra - len(f.bytes())
		var padding [][]byte
		for remaining > 0 {
			size := remaining
			if size > 8197 {
				size = 8197
			}
			if remaining-size > 0 && remaining-size < 8 {
				size -= 8 - (remaining - size)
			}
			if size < 8 {
				t.Fatal("fixture remainder")
			}
			padding = append(padding, packet('S', append(append([]byte("x\x00"), bytes.Repeat([]byte{'v'}, size-8)...), 0)))
			remaining -= size
		}
		frames := append([][]byte{f.frames[0]}, padding...)
		frames = append(frames, f.frames[1:]...)
		data := bytes.Join(frames, nil)
		if len(data) != ReceiveBytes+extra {
			t.Fatal("independent receive size")
		}
		_, e := io.ReadAll(NewReader(bytes.NewReader(data)))
		if (extra == 0 && e != nil) || (extra == 1 && e != ErrWire) {
			t.Fatalf("receive extra %d: %v", extra, e)
		}
	}
}
