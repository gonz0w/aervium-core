// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
)

var errAuditExportBusy = errors.New("durable exporter original owner busy")

type auditExportFiles interface {
	publish(context.Context, statecontrol.ExportBatch) error
	revalidate(context.Context) error
	close() error
}

// Fixed export write sequence, shared only with its concrete native holder and
// pure failure tests. No caller-supplied file or flush receipt enters product.
type auditExportWrite interface {
	establish(context.Context) error
	write(context.Context, []byte) (int, error)
	syncFile(context.Context) error
	syncParent(context.Context) error
	closeFile(context.Context) error
}

func writeAuditBatch(ctx context.Context, w auditExportWrite, b []byte) error {
	if w == nil || !privateLive(ctx) || len(b) < 1 || len(b) > statecontrol.MaxExportBytes {
		return errIdentityOwner
	}
	if w.establish(ctx) != nil || !privateLive(ctx) {
		return errIdentityOwner
	}
	n, e := w.write(ctx, b)
	if e != nil || n != len(b) || !privateLive(ctx) {
		return errIdentityOwner
	}
	if w.syncFile(ctx) != nil || !privateLive(ctx) || w.syncParent(ctx) != nil || !privateLive(ctx) {
		return errIdentityOwner
	}
	if w.closeFile(ctx) != nil || !privateLive(ctx) {
		return errIdentityLifetimeShutdown
	}
	return nil
}

type auditExportOperations interface {
	guard() error
	capture(context.Context) (statecontrol.ExportBatch, error)
	publish(context.Context, statecontrol.ExportBatch) error
	checkpoint(context.Context) error
	close() error
}
type auditExportAttempt struct {
	ops     auditExportOperations
	ctx     context.Context
	binding statecontrol.Binding
	entered bool
}

func (*auditExportAttempt) String() string     { return "[durable export attempt redacted]" }
func (v *auditExportAttempt) GoString() string { return v.String() }
func (e *auditExportAttempt) guard() bool {
	return privateLive(e.ctx) && e.ops.guard() == nil && privateLive(e.ctx)
}

// One finite original service epoch. Returned batch metadata is not permission:
// the fixed original file implementation must positively complete before SQL.
func (e *auditExportAttempt) run() (result error) {
	if e == nil || e.ops == nil || e.entered || !privateLive(e.ctx) {
		return errIdentityOwner
	}
	e.entered = true
	defer func() {
		if recover() != nil {
			result = errIdentityLifetimeShutdown
		}
		cleanup := func() (out error) {
			defer func() {
				if recover() != nil {
					out = errIdentityLifetimeShutdown
				}
			}()
			return e.ops.close()
		}()
		if cleanup != nil || errors.Is(result, errIdentityLifetimeShutdown) {
			result = errIdentityLifetimeShutdown
			retainIdentityShutdown(e)
		} else if result == nil && !privateLive(e.ctx) {
			result = errIdentityOwner
		}
	}()
	if !e.guard() {
		return errIdentityOwner
	}
	b, e1 := e.ops.capture(e.ctx)
	if e1 != nil {
		return e1
	}
	if b.Binding != e.binding || b.Validate() != nil || !e.guard() {
		return errIdentityLifetimeShutdown
	}
	if len(b.Rows) == 0 {
		return nil
	}
	if e.ops.publish(e.ctx, b) != nil || !e.guard() {
		return errIdentityLifetimeShutdown
	}
	if e.ops.checkpoint(e.ctx) != nil || !e.guard() {
		return errIdentityLifetimeShutdown
	}
	return nil
}

type originalAuditExport struct {
	owner    *durableServiceOwner
	database *databaseProcess
	binding  statecontrol.Binding
	files    auditExportFiles
	ctx      context.Context
}

func (*originalAuditExport) String() string     { return "[original durable exporter redacted]" }
func (v *originalAuditExport) GoString() string { return v.String() }

func (o *originalAuditExport) guard() error {
	if o.owner.ops.guard() != nil || o.files != nil && o.files.revalidate(o.ctx) != nil {
		return errIdentityOwner
	}
	return nil
}
func (o *originalAuditExport) capture(ctx context.Context) (statecontrol.ExportBatch, error) {
	r, b, e := o.database.export(ctx, databaseworker.ExportRequest{Action: databaseworker.CaptureExport, Binding: o.binding})
	if e != nil || r.Code != databaseworker.ExportCommitted || r.Commit != statecontrol.Committed {
		return statecontrol.ExportBatch{}, errIdentityLifetimeShutdown
	}
	return b, nil
}
func (o *originalAuditExport) publish(ctx context.Context, b statecontrol.ExportBatch) error {
	if o.files != nil {
		return errIdentityOwner
	}
	original, ok := o.owner.ops.durablePrivateOperations.(durableOriginalOperations)
	if !ok {
		return errIdentityOwner
	}
	o.files = newAuditExportFiles(original.owner()) // Effect-free and rooted before open.
	if o.files == nil {
		return errIdentityOwner
	}
	return o.files.publish(ctx, b)
}
func (o *originalAuditExport) checkpoint(ctx context.Context) error {
	r, _, e := o.database.export(ctx, databaseworker.ExportRequest{Action: databaseworker.CheckpointExport, Binding: o.binding})
	if e != nil || r.Code != databaseworker.ExportCommitted || r.Commit != statecontrol.Committed {
		return errIdentityLifetimeShutdown
	}
	return nil
}
func (o *originalAuditExport) close() error {
	if o.files != nil {
		guard := o.files.revalidate(o.ctx)
		if e := o.files.close(); e != nil {
			return e
		}
		return guard
	}
	return nil
}

// exportAudit is the fixed private service path; it has no key, Seal, SQL,
// destination or scheduling callback input and is available at audit capacity.
func (o *durableServiceOwner) exportAudit(ctx context.Context) error {
	if !databaseworker.DurableActivationAvailable() || o == nil {
		return errIdentityOwner
	}
	if !o.operation.TryLock() {
		return errAuditExportBusy
	}
	defer o.operation.Unlock()
	if o.private == nil || o.private.state == nil || o.ops == nil || ctx == nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	db, ok := o.ops.database.(*databaseProcess)
	if !ok {
		return errIdentityOwner
	}
	o.ops.request = ctx
	defer func() { o.ops.request = nil }()
	s := o.private.state
	return s.run(true, func(work context.Context) error {
		attempt := &auditExportAttempt{ctx: work, binding: s.binding, ops: &originalAuditExport{owner: o, database: db, binding: s.binding, ctx: work}}
		return attempt.run()
	})
}
func auditExportName(b statecontrol.ExportBatch, suffix [16]byte) (string, error) {
	if b.Validate() != nil || len(b.Rows) < 1 || suffix == ([16]byte{}) {
		return "", errIdentityOwner
	}
	return fmt.Sprintf("audit-v1-%020d-%020d-%x.jsonl", b.Rows[0].Sequence, b.Rows[len(b.Rows)-1].Sequence, suffix), nil
}

type exportChild interface {
	export(context.Context, databaseworker.ExportRequest) (databaseworker.ExportResult, statecontrol.ExportBatch, error)
}

func (p *databaseProcess) export(ctx context.Context, q databaseworker.ExportRequest) (databaseworker.ExportResult, statecontrol.ExportBatch, error) {
	empty := statecontrol.ExportBatch{}
	if p == nil || !databaseworker.DurableActivationAvailable() {
		return databaseworker.ExportResult{}, empty, errIdentityOwner
	}
	p.operation.Lock()
	defer p.operation.Unlock()
	if !p.ready || p.closed || p.installerOwner != nil || ctx != p.ctx || ctx == nil || ctx.Err() != nil || p.sources == nil {
		return databaseworker.ExportResult{}, empty, errIdentityOwner
	}
	d, e := databaseAttemptDeadline(ctx, time.Now())
	child, ok := p.child.(exportChild)
	if e != nil || !ok {
		return databaseworker.ExportResult{}, empty, errIdentityOwner
	}
	failed := func() (databaseworker.ExportResult, statecontrol.ExportBatch, error) {
		p.ready = false
		p.closeErr = errIdentityLifetimeShutdown
		retainIdentityShutdown(p)
		return databaseworker.ExportResult{}, empty, errIdentityLifetimeShutdown
	}
	if p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) {
		return failed()
	}
	r, b, e := child.export(ctx, q)
	if e != nil || !databaseAttemptLive(ctx, d, time.Now()) || p.sources.revalidate() != nil || !databaseAttemptLive(ctx, d, time.Now()) || r.Action != q.Action || r.Code != databaseworker.ExportCommitted || r.Commit != statecontrol.Committed {
		return failed()
	}
	if q.Action == databaseworker.CaptureExport && (b.Binding != q.Binding || b.Validate() != nil) {
		return failed()
	}
	return r, b, nil
}
