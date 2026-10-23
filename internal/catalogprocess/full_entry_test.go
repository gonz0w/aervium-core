// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestFullRootHelperCommandContract(t *testing.T) {
	deadline := time.Now().Add(2 * time.Second)
	for _, profile := range []struct {
		full             bool
		kind, executable string
	}{
		{false, "owner", "/usr/local/libexec/aervium-schema-role-owner-v1"},
		{false, "observer", "/usr/local/libexec/aervium-schema-role-observer-v1"},
		{true, "owner", "/usr/local/libexec/aervium-schema-full-owner-v1"},
		{true, "observer", "/usr/local/libexec/aervium-schema-full-observer-v1"},
	} {
		for _, peer := range []string{"runtime", "migrator"} {
			c, e := rootHelperCommand(profile.kind, peer, profile.full, deadline)
			if e != nil || c == nil {
				t.Fatal("fixed command metadata", e)
			}
			if c.Path != profile.executable || !slices.Equal(c.Args, []string{profile.executable, peer, strconv.FormatInt(deadline.UnixNano(), 10)}) || !slices.Equal(c.Env, []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}) || c.Dir != "/" {
				t.Fatal("path/argv/environment substitution")
			}
			if c.Process != nil || c.ProcessState != nil || c.SysProcAttr != nil || len(c.ExtraFiles) != 0 || c.Stdin != nil || c.Stdout != nil || c.Stderr != nil {
				t.Fatal("metadata constructor acquired execution authority")
			}
			c.Args[1], c.Env[0] = "foreign", "PGHOST=foreign"
			next, e := rootHelperCommand(profile.kind, peer, profile.full, deadline)
			if e != nil || next.Args[1] != peer || next.Env[0] != "PATH=/usr/bin:/bin" {
				t.Fatal("command metadata shared across calls")
			}
		}
	}
	for _, value := range []string{"", "server", "/bin/sh", "owner;id", "observer\n"} {
		if c, e := rootHelperCommand(value, "runtime", true, deadline); c != nil || e == nil {
			t.Fatal("foreign kind admitted")
		}
	}
	for _, value := range []string{"", "postgres", "Runtime", "runtime ", "migrator\n", "runtime;id", "--runtime", "runtime\x00migrator"} {
		if c, e := rootHelperCommand("owner", value, true, deadline); c != nil || e == nil {
			t.Fatal("foreign peer admitted")
		}
	}
	for _, d := range []time.Time{{}, time.Unix(0, -1), time.Now().Add(-time.Second), time.Now().Add(6 * time.Second)} {
		if c, e := rootHelperCommand("owner", "runtime", false, d); c != nil || e == nil {
			t.Fatal("missing/expired/widened original deadline admitted")
		}
	}
}

func TestFullEntryPureOriginalMetadata(t *testing.T) {
	now := time.Now()
	env := []string{"LC_ALL=C", "PATH=/usr/bin:/bin", "LANG=C"}
	for _, kind := range []string{"owner", "observer"} {
		index := childToolIndex(kind)
		args := []string{fullInstalledToolPaths[index], "runtime", strconv.FormatInt(now.Add(time.Second).UnixNano(), 10)}
		peer, d, ok := fullEntryDeadline(args, env, kind, now)
		if !ok || peer != "runtime" || d != now.Add(time.Second) {
			t.Fatal("original bound", kind)
		}
		for _, change := range []string{"path", "peer", "leadingzero", "expired", "wide", "extraarg", "extraenv", "dupenv"} {
			a := append([]string(nil), args...)
			v := append([]string(nil), env...)
			switch change {
			case "path":
				a[0] = installedToolPaths[index]
			case "peer":
				a[1] = "postgres"
			case "leadingzero":
				a[2] = "0" + a[2]
			case "expired":
				a[2] = strconv.FormatInt(now.UnixNano(), 10)
			case "wide":
				a[2] = strconv.FormatInt(now.Add(5*time.Second+1).UnixNano(), 10)
			case "extraarg":
				a = append(a, "flag")
			case "extraenv":
				v = append(v, "PGHOST=untrusted")
			case "dupenv":
				v[1] = v[0]
			}
			if _, _, ok := fullEntryDeadline(a, v, kind, now); ok {
				t.Fatal("metadata substitution", change)
			}
		}
	}
	if _, _, ok := fullEntryDeadline(nil, nil, "other", now); ok {
		t.Fatal("kind")
	}
}

type entryPureWriter struct {
	out    bytes.Buffer
	cancel context.CancelFunc
	short  bool
}

func (w *entryPureWriter) Write(b []byte) (int, error) {
	if w.cancel != nil {
		w.cancel()
	}
	if w.short {
		return 0, io.ErrShortWrite
	}
	n := min(len(b), 3)
	return w.out.Write(b[:n])
}
func TestFullEntryPureOutputBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	w := &entryPureWriter{}
	data := []byte("PUBLIC\n")
	if writeFullEntry(ctx, w, data) != nil || !bytes.Equal(w.out.Bytes(), data) {
		t.Fatal("partial positive writes")
	}
	failed, stop := context.WithCancel(ctx)
	w = &entryPureWriter{cancel: stop}
	if writeFullEntry(failed, w, data) == nil {
		t.Fatal("late cancellation")
	}
	w = &entryPureWriter{short: true}
	if writeFullEntry(ctx, w, data) == nil {
		t.Fatal("short write")
	}
	if writeFullEntry(context.Background(), w, data) == nil {
		t.Fatal("missing original deadline")
	}
	expired, end := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer end()
	if writeFullEntry(expired, w, data) == nil {
		t.Fatal("expired original")
	}
	// No valid original context: all platforms refuse before fd or credential work.
	if _, _, e := prepareFullEntryPipes(context.Background()); e == nil {
		t.Fatal("native pipe refusal")
	}
}
