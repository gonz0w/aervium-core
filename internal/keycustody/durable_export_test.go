// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/auditcopy"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

// Public canonical audit metadata and fake operation counts only. No file,
// entropy, key, credential, private crypto, child or DB/native effect occurs.
type exportParentFake struct {
	batch        statecontrol.ExportBatch
	calls        []string
	fail         string
	closeUnknown bool
	when         func(string)
}

func (f *exportParentFake) call(name string) error {
	f.calls = append(f.calls, name)
	if f.when != nil {
		f.when(name)
	}
	if f.fail == name {
		return errIdentityOwner
	}
	return nil
}
func (f *exportParentFake) guard() error { return f.call("guard") }
func (f *exportParentFake) capture(context.Context) (statecontrol.ExportBatch, error) {
	return f.batch, f.call("read-commit-idle")
}
func (f *exportParentFake) publish(ctx context.Context, b statecontrol.ExportBatch) error {
	if b.Validate() != nil {
		return errIdentityOwner
	}
	return f.call("exclusive-complete-write-file-sync-parent-sync-close")
}
func (f *exportParentFake) checkpoint(context.Context) error { return f.call("checkpoint-commit") }
func (f *exportParentFake) close() error {
	_ = f.call("join-original")
	if f.closeUnknown {
		return errIdentityLifetimeShutdown
	}
	return nil
}
func exportParentFixture(t *testing.T) (*auditExportAttempt, *exportParentFake, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	b := statecontrol.ExportBatch{Binding: statecontrol.Binding{Environment: [16]byte{1}}, LastSequence: 1}
	copy(b.Binding.Account[:], "000000000001")
	r := durableaudit.Record{Binding: durableaudit.Binding{Environment: b.Binding.Environment, Account: string(b.Binding.Account[:])}, Sequence: 1, EventID: [16]byte{1}, RequestID: [16]byte{2}, Time: durableaudit.UTC{Seconds: 1}, Service: "sts", Action: "GetCallerIdentity", Result: "error", Code: "SignatureDoesNotMatch", Phase: "result"}
	canonical, e := durableaudit.Encode(r)
	if e != nil {
		t.Fatal(e)
	}
	b.Rows = []durableaudit.EventRow{{Binding: r.Binding, Sequence: 1, EventID: r.EventID, Contract: 1, Canonical: canonical, RecordBytes: uint32(len(canonical))}}
	f := &exportParentFake{batch: b}
	a := &auditExportAttempt{ctx: ctx, binding: b.Binding, ops: f}
	t.Cleanup(func() { forgetIdentityShutdownFixture(a) })
	return a, f, cancel
}
func TestDurableExportPureFixedOrderAndEmptyNoFile(t *testing.T) {
	a, f, _ := exportParentFixture(t)
	if a.run() != nil {
		t.Fatal("run")
	}
	want := []string{"guard", "read-commit-idle", "guard", "exclusive-complete-write-file-sync-parent-sync-close", "guard", "checkpoint-commit", "guard", "join-original"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatal("checkpoint preceded positive file sequence")
	}
	n := len(f.calls)
	if a.run() == nil || len(f.calls) != n {
		t.Fatal("attempt replay")
	}
	a, f, _ = exportParentFixture(t)
	f.batch.Rows = nil
	f.batch.LastSequence = 0
	if a.run() != nil {
		t.Fatal("empty")
	}
	for _, name := range f.calls {
		if name == "checkpoint-commit" || strings.HasPrefix(name, "exclusive-") {
			t.Fatal("empty batch created file/entropy or checkpoint")
		}
	}
}
func TestDurableExportPureFailureCancellationAndUnknownRetain(t *testing.T) {
	for _, mode := range []string{"guard", "read-commit-idle", "exclusive-complete-write-file-sync-parent-sync-close", "checkpoint-commit", "close", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			a, f, cancel := exportParentFixture(t)
			f.fail = mode
			f.closeUnknown = mode == "close"
			if mode == "cancel" {
				f.when = func(name string) {
					if strings.HasPrefix(name, "exclusive-") {
						cancel()
					}
				}
			}
			e := a.run()
			if e == nil {
				t.Fatal("failed operation succeeded")
			}
			if mode == "close" && !errors.Is(e, errIdentityLifetimeShutdown) {
				t.Fatal("unknown close downgraded")
			}
			if mode == "cancel" || strings.HasPrefix(mode, "exclusive-") {
				for _, name := range f.calls {
					if name == "checkpoint-commit" {
						t.Fatal("checkpoint after failed/expired file operation")
					}
				}
			}
		})
	}
}

type exportWriteFake struct {
	calls  []string
	fail   string
	short  bool
	cancel context.CancelFunc
}

func (f *exportWriteFake) call(n string) error {
	f.calls = append(f.calls, n)
	if f.cancel != nil && n == f.fail {
		f.cancel()
	}
	if n == f.fail {
		return errIdentityOwner
	}
	return nil
}
func (f *exportWriteFake) establish(context.Context) error {
	return f.call("exclusive-owner-acl-before-bytes")
}
func (f *exportWriteFake) write(_ context.Context, b []byte) (int, error) {
	e := f.call("complete-write")
	if f.short {
		return len(b) - 1, e
	}
	return len(b), e
}
func (f *exportWriteFake) syncFile(context.Context) error   { return f.call("file-fsync") }
func (f *exportWriteFake) syncParent(context.Context) error { return f.call("parent-fsync") }
func (f *exportWriteFake) closeFile(context.Context) error  { return f.call("original-file-close") }
func TestDurableExportPureShortWriteAndEveryFlushBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body := []byte("public opaque selected canonical bytes\n")
	f := &exportWriteFake{}
	if writeAuditBatch(ctx, f, body) != nil || !reflect.DeepEqual(f.calls, []string{"exclusive-owner-acl-before-bytes", "complete-write", "file-fsync", "parent-fsync", "original-file-close"}) {
		t.Fatal("fixed flush order")
	}
	for _, mode := range []string{"exclusive-owner-acl-before-bytes", "complete-write", "file-fsync", "parent-fsync", "original-file-close", "short"} {
		f = &exportWriteFake{fail: mode, short: mode == "short"}
		if writeAuditBatch(ctx, f, body) == nil {
			t.Fatal("failed write/flush admitted")
		}
		if mode == "short" && len(f.calls) != 2 {
			t.Fatal("short write retried or synchronized")
		}
	}
	ctx2, cancel2 := context.WithCancel(ctx)
	f = &exportWriteFake{fail: "file-fsync", cancel: cancel2}
	if writeAuditBatch(ctx2, f, body) == nil || len(f.calls) != 3 {
		t.Fatal("cancelled sync renewed authority")
	}
}
func TestDurableExportPureFixedNameAndNullGate(t *testing.T) {
	_, f, _ := exportParentFixture(t)
	image, e := auditcopy.Prepare(f.batch, [16]byte{1})
	if e != nil || image.Name != "audit-v1-00000000000000000001-00000000000000000001-01000000000000000000000000000000.jsonl" {
		t.Fatal("derived filename")
	}
	retry, e := auditcopy.Prepare(f.batch, [16]byte{2})
	if e != nil || image.Name == retry.Name {
		t.Fatal("retry filename")
	}
	if got, err := auditcopy.Inspect(f.batch.Binding, image, retry); err != nil || got != (auditcopy.Summary{Unique: 1, Duplicates: 1}) {
		t.Fatal("detached retry")
	}
	if _, e = auditcopy.Prepare(f.batch, [16]byte{}); e == nil {
		t.Fatal("zero randomness")
	}
	if (*durableServiceOwner)(nil).exportAudit(context.Background()) == nil {
		t.Fatal("null gate/owner bypass")
	}
}

type exportLowerGuardFake struct{ durablePrivateOperations }

func (exportLowerGuardFake) guard() error { return nil }

type exportRetainedFileFake struct {
	changed        bool
	checks, closes int
}

func (*exportRetainedFileFake) publish(context.Context, statecontrol.ExportBatch) error { return nil }
func (f *exportRetainedFileFake) revalidate(context.Context) error {
	f.checks++
	if f.changed {
		return errIdentityOwner
	}
	return nil
}
func (f *exportRetainedFileFake) close() error { f.closes++; return nil }
func TestDurableExportPureOriginalGuardRevalidatesRetainedCopy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	files := &exportRetainedFileFake{}
	o := &originalAuditExport{ctx: ctx, files: files, owner: &durableServiceOwner{ops: &durableServiceOperations{durablePrivateOperations: exportLowerGuardFake{}, request: ctx}}}
	if o.guard() != nil || files.checks != 1 {
		t.Fatal("retained file not included in original guard")
	}
	files.changed = true
	if o.guard() == nil || files.checks != 2 {
		t.Fatal("changed original copy still eligible for checkpoint")
	}
	if o.close() == nil || files.checks != 3 || files.closes != 1 {
		t.Fatal("final retained recheck/positive close omitted")
	}
}
