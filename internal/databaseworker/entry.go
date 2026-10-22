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
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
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
	if e != nil || !sameCredentials(initial, plan.initial) {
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
	for count := 0; ; {
		var command [1]byte
		if _, e = io.ReadFull(input, command[:]); e != nil || !guard() {
			return ErrAdmission
		}
		switch command[0] {
		case 'V':
			if count >= MaxChecks {
				return ErrAdmission
			}
			count++
			if e = connection.check(ctx); e != nil || !guard() || WriteResponse(output, Checked) != nil {
				return ErrAdmission
			}
		case 'T':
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
		case 'F':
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
		case 'C':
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
