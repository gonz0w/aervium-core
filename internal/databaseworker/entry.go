// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/servicephase"
)

const MaxChecks = 64

// Serve is only the private installed child entry. It does not acquire parent
// authority, access keys or register a provision/start/status command. Unsupported
// kernel capture refuses before inspecting IPC or constructing the DB engine.
func Serve(input, output *os.File) error {
	initial, e := localidentity.CaptureCredentials()
	if e != nil || !credentialShape(initial) {
		return ErrAdmission
	}
	d, e := entryDeadline(os.Environ())
	if e != nil || input == nil || output == nil {
		return ErrAdmission
	}
	for _, f := range []*os.File{input, output} {
		s, e := f.Stat()
		if e != nil || s.Mode()&os.ModeNamedPipe == 0 {
			return ErrAdmission
		}
	}
	if input.SetReadDeadline(d) != nil || output.SetWriteDeadline(d) != nil {
		return ErrAdmission
	}
	ctx, e := servicephase.New(context.Background(), d)
	if e != nil {
		return ErrAdmission
	}
	defer ctx.Fail()
	return serve(ctx, input, output, initial, localidentity.CaptureCredentials, newDatabaseConnection)
}

func entryDeadline(environment []string) (time.Time, error) {
	if len(environment) != 4 {
		return time.Time{}, ErrAdmission
	}
	seen := map[string]string{}
	for _, v := range environment {
		k, val, ok := strings.Cut(v, "=")
		if !ok || seen[k] != "" {
			return time.Time{}, ErrAdmission
		}
		seen[k] = val
	}
	if seen["LANG"] != "C" || seen["LC_ALL"] != "C" || seen["PATH"] != "/usr/bin:/bin" {
		return time.Time{}, ErrAdmission
	}
	raw, ok := seen[DeadlineEnvironment]
	if !ok {
		return time.Time{}, ErrAdmission
	}
	n, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || strconv.FormatInt(n, 10) != raw {
		return time.Time{}, ErrAdmission
	}
	d := time.Unix(0, n)
	if !validDeadline(d) {
		return time.Time{}, ErrAdmission
	}
	return d, nil
}

func serve(ctx context.Context, input io.Reader, output io.Writer, initial localidentity.Credentials, capture func() (localidentity.Credentials, error), create func(databasePlan) databaseConnection) (result error) {
	if ctx == nil || ctx.Err() != nil || capture == nil || create == nil || output == nil {
		return ErrAdmission
	}
	d, ok := ctx.Deadline()
	if !ok || !validDeadline(d) {
		return ErrAdmission
	}
	plan, e := readRequest(input, d)
	if e != nil || (plan.install && !databaseStateCatalogAdmitted()) || !sameCredentials(initial, plan.initial) {
		return ErrAdmission
	}
	guard := func() bool { now, e := capture(); return e == nil && sameCredentials(initial, now) && ctx.Err() == nil }
	if !guard() {
		return ErrAdmission
	}
	// The original concrete engine, including partial acquisition, is rooted
	// before its first syscall. Its process lifetime remains the outer join.
	connection := create(plan)
	if connection == nil {
		return ErrAdmission
	}
	closeCalled := false
	var closeOutcome error
	closeOriginal := func() error {
		if !closeCalled {
			closeCalled = true
			closeOutcome = connection.close(ctx)
		}
		return closeOutcome
	}
	defer func() {
		closed := closeOriginal()
		if closed != nil {
			result = ErrCleanup
		}
		if result != nil {
			code := Rejected
			if result == ErrBusy {
				code = Busy
			}
			if result == ErrCleanup {
				code = CleanupUnconfirmed
			}
			_ = WriteResponse(output, code)
		}
	}()
	if e = connection.open(ctx); e != nil || !guard() {
		return ErrAdmission
	}
	locked, e := connection.tryLock(ctx)
	if e == ErrBusy && !locked {
		return ErrBusy
	}
	if e != nil {
		return ErrAdmission
	}
	if !locked {
		return ErrBusy
	}
	if !guard() || WriteResponse(output, Ready) != nil {
		return ErrAdmission
	}
	installEntered := false
	for count := 0; ; {
		var command [1]byte
		if _, e = io.ReadFull(input, command[:]); e != nil || !guard() {
			return ErrAdmission
		}
		if plan.service {
			phase := servicephase.From(ctx)
			if phase == nil {
				return ErrAdmission
			}
			state, _, _, live := phase.Snapshot()
			if !live || state == servicephase.Stopping && command[0] != 'C' || state == servicephase.Idle && command[0] != byte(BeginServiceEpoch) && command[0] != byte(StopService) {
				return ErrAdmission
			}
		}
		if plan.install && command[0] != 'I' && command[0] != 'C' {
			return ErrAdmission
		}
		switch command[0] {
		case 'I':
			if installEntered || !plan.install || !plan.administrator || !databaseStateCatalogAdmitted() || count > MaxChecks-2 {
				return ErrAdmission
			}
			installEntered = true
			initialDeadline, _ := ctx.Deadline()
			parseDeadline := minTime(initialDeadline, time.Now().Add(5*time.Second))
			if !setServiceIO(input, output, parseDeadline, false) {
				return ErrAdmission
			}
			deadline, err := ReadInstallRequest(input, ctx)
			engine, capable := connection.(interface {
				install(context.Context, io.Writer) error
			})
			if err != nil || !capable || !guard() {
				return ErrAdmission
			}
			work, cancel := context.WithDeadline(ctx, deadline)
			if !setServiceIO(input, output, deadline, false) {
				cancel()
				return ErrAdmission
			}
			count += 2
			failure := connection.check(work)
			if failure == nil && guard() {
				failure = engine.install(work, output)
			} else {
				failure = ErrAdmission
			}
			if failure == nil && guard() {
				failure = connection.check(work)
			} else {
				failure = ErrAdmission
			}
			live := work.Err() == nil && time.Now().Before(deadline)
			cancel()
			if failure != nil || !live || !guard() || WriteResponse(output, Checked) != nil {
				return ErrAdmission
			}
			if !time.Now().Before(deadline) || !guard() || !setServiceIO(input, output, initialDeadline, false) {
				return ErrAdmission
			}
		case 'V':
			if !serviceSQLAllowed(ctx) {
				return ErrAdmission
			}
			if count >= MaxChecks {
				return ErrAdmission
			}
			count++
			if e = connection.check(ctx); e != nil || !guard() || WriteResponse(output, Checked) != nil {
				return ErrAdmission
			}
		case 'T':
			if !serviceSQLAllowed(ctx) {
				return ErrAdmission
			}
			// Null native catalog acceptance is an independent, compiled refusal;
			// no request flag, parsed state or test callback supplies admission.
			if !databaseStateCatalogAdmitted() || count > MaxChecks-2 {
				return ErrAdmission
			}
			transaction, err := ReadTransactionRequest(input)
			engine, capable := connection.(interface {
				transact(context.Context, TransactionRequest, io.Writer) error
			})
			if err != nil || !capable || !guard() {
				return ErrAdmission
			}
			count += 2 // Both guard checks consume the original 64-check budget.
			if connection.check(ctx) != nil || !guard() || engine.transact(ctx, transaction, output) != nil || connection.check(ctx) != nil || !guard() || WriteResponse(output, Checked) != nil {
				return ErrAdmission
			}
		case 'X':
			if !plan.service || !serviceSQLAllowed(ctx) || !databaseStateCatalogAdmitted() || count > MaxChecks-2 {
				return ErrAdmission
			}
			q, err := ReadExportRequest(input)
			engine, capable := connection.(interface {
				export(context.Context, ExportRequest, io.Writer) error
			})
			if err != nil || !capable || !guard() {
				return ErrAdmission
			}
			count += 2
			if connection.check(ctx) != nil || !guard() || engine.export(ctx, q, output) != nil || connection.check(ctx) != nil || !guard() || WriteResponse(output, Checked) != nil {
				return ErrAdmission
			}
		case 'R':
			if !plan.service || !serviceSQLAllowed(ctx) || !databaseStateCatalogAdmitted() || count > MaxChecks-2 {
				return ErrAdmission
			}
			read, err := ReadReadRequest(input)
			engine, capable := connection.(interface {
				read(context.Context, ReadRequest, io.Writer) error
			})
			if err != nil || !capable || !guard() {
				return ErrAdmission
			}
			count += 2
			if connection.check(ctx) != nil || !guard() || engine.read(ctx, read, output) != nil || connection.check(ctx) != nil || !guard() || WriteResponse(output, Checked) != nil {
				return ErrAdmission
			}
		case 'F':
			if plan.service || !serviceSQLAllowed(ctx) {
				return ErrAdmission
			}
			if !databaseStateCatalogAdmitted() || count > MaxChecks-2 {
				return ErrAdmission
			}
			fresh, err := ReadFreshRequest(input)
			engine, capable := connection.(interface {
				fresh(context.Context, FreshRequest, io.Writer) error
			})
			if err != nil || !capable || !guard() {
				return ErrAdmission
			}
			count += 2
			if connection.check(ctx) != nil || !guard() || engine.fresh(ctx, fresh, output) != nil || connection.check(ctx) != nil || !guard() || WriteResponse(output, Checked) != nil {
				return ErrAdmission
			}
		case byte(PromoteService), byte(BeginServiceEpoch), byte(EndServiceEpoch), byte(StopService):
			if !plan.service || !databaseStateCatalogAdmitted() {
				return ErrAdmission
			}
			phase := servicephase.From(ctx)
			if phase == nil {
				return ErrAdmission
			}
			action := ServiceAction(command[0])
			ackDeadline, hasBound := ctx.Deadline()
			if !hasBound {
				ackDeadline = time.Now().Add(5 * time.Second)
			} else {
				ackDeadline = minTime(ackDeadline, time.Now().Add(5*time.Second))
			}
			if !setServiceIO(input, output, ackDeadline, false) {
				return ErrAdmission
			}
			request, err := ReadServiceCommand(input, action)
			if err != nil || ((action == BeginServiceEpoch || action == StopService) && request.Deadline.After(ackDeadline)) {
				phase.Fail()
				return ErrAdmission
			}
			if action == BeginServiceEpoch || action == StopService {
				ackDeadline = request.Deadline
				if !setServiceIO(input, output, ackDeadline, false) {
					phase.Fail()
					return ErrAdmission
				}
			}
			engine, ok := connection.(interface {
				service(context.Context, ServiceCommand) error
			})
			if !ok {
				return ErrAdmission
			}
			if action == PromoteService || action == EndServiceEpoch {
				if count >= MaxChecks || connection.check(ctx) != nil || !guard() {
					phase.Fail()
					return ErrAdmission
				}
				count++
			}
			if engine.service(ctx, request) != nil || !writeServiceAck(output, phase, request, ackDeadline, guard) {
				phase.Fail()
				return ErrAdmission
			}
			if action == BeginServiceEpoch || action == StopService {
				count = 0
			}
			if action == PromoteService || action == EndServiceEpoch {
				if !setServiceIO(input, output, time.Time{}, true) {
					phase.Fail()
					return ErrAdmission
				}
			}
		case 'C':
			if plan.service {
				phase := servicephase.From(ctx)
				if phase == nil {
					return ErrAdmission
				}
				state, _, _, live := phase.Snapshot()
				if !live || state != servicephase.Stopping {
					return ErrAdmission
				}
			}

			// Parent closes its original input after this byte. Extra commands or
			// an inherited writer refuse instead of being ignored as clean exit.
			if n, e := input.Read(command[:]); n != 0 || e != io.EOF || !guard() {
				return ErrAdmission
			}
			if closeOriginal() != nil {
				return ErrCleanup
			}
			if !guard() || WriteResponse(output, Closed) != nil {
				return ErrAdmission
			}
			return nil
		default:
			return ErrAdmission
		}
	}
}

func writeServiceAck(output io.Writer, phase *servicephase.Context, command ServiceCommand, captured time.Time, guard func() bool) bool {
	if phase == nil || guard == nil || !time.Now().Before(captured) || !guard() {
		return false
	}
	state, id, _, live := phase.Snapshot()
	want := servicephase.Idle
	if command.Action == BeginServiceEpoch {
		want = servicephase.Epoch
	}
	if command.Action == StopService {
		want = servicephase.Stopping
	}
	if !live || state != want || (command.Action == BeginServiceEpoch || command.Action == EndServiceEpoch) && id != command.Epoch || WriteServiceResponse(output, command.Action) != nil || !time.Now().Before(captured) || !guard() {
		return false
	}
	_, _, _, live = phase.Snapshot()
	return live
}

// ExitCode contains no diagnostic data. Parent success additionally requires
// original Wait, EOF/pipe/operation joins and its retained custody guards.
func ExitCode(err error) int {
	switch err {
	case nil:
		return 0
	case ErrBusy:
		return 4
	case ErrCleanup:
		return 3
	default:
		return 2
	}
}

// Output keeps the captured acknowledgement deadline through P/J. Only the
// original idle input clears after that positive write; the next E/S bounds both.
func setServiceIO(input io.Reader, output io.Writer, d time.Time, idle bool) bool {
	if v, ok := input.(interface{ SetReadDeadline(time.Time) error }); ok && v.SetReadDeadline(d) != nil {
		return false
	}
	if !idle {
		if v, ok := output.(interface{ SetWriteDeadline(time.Time) error }); ok && v.SetWriteDeadline(d) != nil {
			return false
		}
	}
	return true
}
