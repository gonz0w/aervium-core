// SPDX-License-Identifier: BSD-3-Clause
package statecontrol

import (
	"context"
	"encoding/binary"
	"github.com/gonz0w/aervium-core/internal/durableaudit"
	"testing"
	"time"
)

type runtimeSession struct {
	*freshSession
	updateTag string
}

func (f *runtimeSession) exec(ctx context.Context, sql string, args ...any) (string, error) {
	if sql != runtimeExportSQL {
		return f.freshSession.exec(ctx, sql, args...)
	}
	if len(args) != 8 {
		f.t.Fatal("counterarguments")
	}
	if string(args[0].([]byte)) != string(f.binding.Environment[:]) || string(args[1].([]byte)) != string(f.binding.Account[:]) || binary.BigEndian.Uint64(args[2].([]byte)) != 1 || args[3].(int32) != 1 || args[4].(int64) < 1 || binary.BigEndian.Uint64(args[5].([]byte)) != 0 || args[6].(int32) != 0 || args[7].(int64) != 0 {
		f.t.Fatal("counterbinding")
	}
	f.calls = append(f.calls, sql)
	if f.hook != nil {
		f.hook(sql)
	}
	if f.updateTag != "" {
		return f.updateTag, nil
	}
	return "UPDATE 1", nil
}
func runtimeFixture(t *testing.T) (*Control, *runtimeSession, context.CancelFunc) {
	c, f, _ := pureFixture(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	c.ctx = ctx
	c.deadline, _ = ctx.Deadline()
	s := &runtimeSession{freshSession: &freshSession{fakeSession: f}}
	c.session = s
	return c, s, cancel
}
func runtimeRecord(c *Control) durableaudit.Record {
	return durableaudit.Record{Binding: durableaudit.Binding{Environment: c.binding.Environment, Account: string(c.binding.Account[:])}, EventID: [16]byte{1}, RequestID: [16]byte{2}, Time: durableaudit.UTC{Seconds: 2000}, Service: "sts", Action: "GetCallerIdentity", Result: "error", Code: "SignatureDoesNotMatch", Phase: "result"}
}
func stageRuntime(c *Control, f *runtimeSession) {
	c.runtimeRead = &runtimeReadState{deadline: c.deadline, service: "sts", action: "GetCallerIdentity", loaded: true, at: UTC{Seconds: 2000}, ids: map[string]bool{}}
	c.streaming = true
	c.retain()
	f.state = 'T'
	f.rows[qWatermark.sql] = [][][]byte{pureRow(string(byteaText(c.binding.Environment[:])), string(byteaText(c.binding.Account[:])), "2000", "0")}
	f.rows[qAuditState.sql] = [][][]byte{pureRow(string(byteaText(c.binding.Environment[:])), string(byteaText(c.binding.Account[:])), "1", string(generation(0)), string(generation(0)), "0", "0")}
}
func TestRuntimeReadPureOriginalAnchorAndNoPrematureCommit(t *testing.T) {
	c, f, _ := runtimeFixture(t)
	out, e := c.BeginRead()
	if e != nil || out.Commit != NoCommitAttempt || f.state != 'T' || c.runtimeRead == nil {
		t.Fatal("begin")
	}
	anchor := -1
	for i, q := range f.calls {
		if q == qAnchor.sql {
			anchor = i
		}
		if q == "COMMIT" {
			t.Fatal("prematurecommit")
		}
	}
	if anchor < 0 {
		t.Fatal("noanchor")
	}
	before := len(f.calls)
	if _, _, e = c.AdvanceTime(f.at); e != ErrRejected || len(f.calls) != before {
		t.Fatal("borrowedouter")
	}
	out, e = c.AbortRead()
	if e != nil || out.Commit != RolledBack || f.state != 'I' || c.runtimeRead != nil {
		t.Fatal("abort")
	}
}
func TestRuntimeReadPureAuditAndExactCommit(t *testing.T) {
	for _, mode := range []string{"ok", "badupdate", "unknowncommit", "latecommit", "badtime", "badprincipal", "emptysuccess"} {
		t.Run(mode, func(t *testing.T) {
			c, f, cancel := runtimeFixture(t)
			stageRuntime(c, f)
			r := runtimeRecord(c)
			switch mode {
			case "badupdate":
				f.updateTag = "UPDATE 0"
			case "unknowncommit":
				f.tag["COMMIT"] = "SELECT 1"
			case "latecommit":
				f.hook = func(q string) {
					if q == "COMMIT" {
						cancel()
					}
				}
			case "badtime":
				r.Time.Seconds++
			case "emptysuccess":
				r.Result = "success"
				r.Code = ""
			case "badprincipal":
				r.PrincipalID = principalID(1, 1)
			}
			out, e := c.CompleteRead(r)
			if mode == "ok" {
				if e != nil || out.Commit != Committed || c.runtimeRead != nil {
					t.Fatal("positivecommit")
				}
				insert, update, commit := -1, -1, -1
				for i, q := range f.calls {
					switch q {
					case freshAuditSQL:
						insert = i
					case runtimeExportSQL:
						update = i
					case "COMMIT":
						commit = i
					}
				}
				if insert < 0 || update <= insert || commit <= update {
					t.Fatal("atomicorder")
				}
				return
			}
			if e == nil {
				t.Fatal("faultaccepted")
			}
			if mode == "unknowncommit" && out.Commit != CommitUnknown {
				t.Fatal("unknownlost")
			}
			if mode == "latecommit" && out.Commit != Committed {
				t.Fatal("latepositivelost")
			}
			before := len(f.calls)
			if _, e = c.CompleteRead(r); e == nil || len(f.calls) != before {
				t.Fatal("terminalreplay")
			}
		})
	}
}
func TestRuntimeReadPureFiniteOriginalDeadlineAndPayload(t *testing.T) {
	c, f, _ := runtimeFixture(t)
	c.deadline = time.Now().Add(time.Minute)
	before := len(f.calls)
	if _, e := c.BeginRead(); e == nil || len(f.calls) != before {
		t.Fatal("unboundedbegin")
	}
	c, f, _ = runtimeFixture(t)
	stageRuntime(c, f)
	c.runtimeRead.deadline = time.Now().Add(-time.Nanosecond)
	if out, e := c.CompleteRead(runtimeRecord(c)); e != ErrCleanup || out.Commit != NoCommitAttempt || f.state != 'T' {
		t.Fatal("expiredrenewed")
	}
	if p, ok := ProjectionForStatement(runtimeExportSQL); !ok || p.CommandTag != "UPDATE 1" || p.TxStatuses != "T" {
		t.Fatal("wireprofile")
	}
}

func TestRuntimeReadPureEndpointHasNoAuditAndCannotAuthorizeSTS(t *testing.T) {
	c, f, _ := runtimeFixture(t)
	stageRuntime(c, f)
	c.runtimeRead.endpoint = true
	out, e := c.CompleteEndpoint(UTC{Seconds: 2000})
	if e != nil || out.Commit != Committed {
		t.Fatal("endpointcommit")
	}
	for _, q := range f.calls {
		if q == freshAuditSQL || q == runtimeExportSQL {
			t.Fatal("tlsisauditaction")
		}
	}
	c, f, _ = runtimeFixture(t)
	stageRuntime(c, f)
	c.runtimeRead.endpoint = true
	out, e = c.CompleteRead(runtimeRecord(c))
	if e == nil || out.Commit != RolledBack {
		t.Fatal("endpointbecameidentityauthority")
	}
	for _, q := range f.calls {
		if q == freshAuditSQL || q == runtimeExportSQL {
			t.Fatal("crossphaseaudit")
		}
	}
}
