// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"testing"
	"time"
)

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
