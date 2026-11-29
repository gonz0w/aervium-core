// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"strings"
	"testing"
	"time"
)

type installPureChild struct {
	pureTransactionChild
	out          databaseworker.InstallResult
	installCalls int
	at           time.Time
	cancel       context.CancelFunc
}

func (c *installPureChild) install(_ context.Context, d time.Time) (databaseworker.InstallResult, error) {
	c.installCalls++
	c.at = d
	if c.cancel != nil {
		c.cancel()
	}
	return c.out, nil
}
func TestSchemaInstallPureOriginalHandoff(t *testing.T) {
	for _, mode := range []string{"success", "rolledback", "unknown", "foreign", "late", "late-final-guard", "source-drift", "rollback-late-final-guard"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			s := &pureTransactionSources{}
			c := &installPureChild{out: databaseworker.InstallResult{Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}}
			switch mode {
			case "rolledback":
				c.out = databaseworker.InstallResult{Code: databaseworker.TransactionRejected, Commit: statecontrol.RolledBack}
			case "unknown":
				c.out = databaseworker.InstallResult{Code: databaseworker.TransactionUnknown, Commit: statecontrol.CommitUnknown}
			case "foreign":
				c.out = databaseworker.InstallResult{Code: databaseworker.TransactionRejected, Commit: statecontrol.CommitUnknown}
			case "late":
				c.cancel = cancel
			case "late-final-guard":
				s.hook = func(n int) {
					if n == 2 {
						cancel()
					}
				}
			case "rollback-late-final-guard":
				c.out = databaseworker.InstallResult{Code: databaseworker.TransactionRejected, Commit: statecontrol.RolledBack}
				s.hook = func(n int) {
					if n == 2 {
						cancel()
					}
				}
			case "source-drift":
				s.failAt = 2
			}
			p := &databaseProcess{ctx: ctx, ready: true, sources: s, child: c, schemaInstall: true, installerOwner: &installerStorageState{}}
			out, e := p.exchangeInstall(ctx)
			if mode == "success" {
				if e != nil || out != c.out || !p.ready {
					t.Fatal("knowncommit")
				}
			} else if mode == "rolledback" {
				if e != errIdentityOwner || !p.ready || out.Commit != statecontrol.RolledBack {
					t.Fatal("knownrollback")
				}
			} else if e != errIdentityLifetimeShutdown || p.ready || p.closeErr != errIdentityLifetimeShutdown {
				t.Fatal("unknown released")
			}
			if mode == "late" || mode == "late-final-guard" || mode == "source-drift" {
				if out.Code != databaseworker.TransactionUnusable || out.Commit != statecontrol.Committed {
					t.Fatal("known commit erased")
				}
			}
			if mode == "rollback-late-final-guard" {
				if out.Code != databaseworker.TransactionCleanup || out.Commit != statecontrol.RolledBack {
					t.Fatal("known rollback erased")
				}
			}
			if c.installCalls != 1 || c.at.IsZero() || time.Until(c.at) > 5*time.Second || s.closes != 0 {
				t.Fatal("originaloneattempt")
			}
			if _, e := p.exchangeInstall(ctx); e == nil || c.installCalls != 1 {
				t.Fatal("replayed installation")
			}
		})
	}
}
func TestSchemaInstallPureExplicitCommandAndNullGate(t *testing.T) {
	args := []string{"install", "--config", "/usr/local/etc/aervium-control/config-v1.json"}
	if !commandShape(args) {
		t.Fatal("explicitinstallshape")
	}
	if b, e := RunDurableCommand(context.Background(), args); e == nil || b != nil {
		t.Fatal("nativegate")
	}
	if e := installInstalled(context.Background(), args[2]); e == nil {
		t.Fatal("directnativegate")
	}
	for _, bad := range [][]string{{"install", "--force", args[2]}, {"install", "--config", args[2], "--repair"}, {"install", "--config", "../relative"}} {
		if commandShape(bad) {
			t.Fatal("override")
		}
	}
	for _, err := range []error{errInstallRejected, errInstallRolledBack, errInstallRecovery} {
		b, status := DurableCommandFailure(err)
		if status < 2 || !strings.Contains(string(b), `"action":"install"`) {
			t.Fatal("redacted classification")
		}
		if errors.Is(err, errInstallRecovery) && !strings.Contains(string(b), `"commit":"unknown"`) {
			t.Fatal("uncertainty erased")
		}
	}
}

func TestSchemaInstallPureUnconfirmedKnowledge(t *testing.T) {
	for _, v := range []databaseworker.InstallResult{{Code: databaseworker.TransactionOK, Commit: statecontrol.Committed}, {Code: databaseworker.TransactionRejected, Commit: statecontrol.RolledBack}, {Code: databaseworker.TransactionRejected, Commit: statecontrol.NoCommitAttempt}, {}} {
		out := installationUnconfirmedResult(v)
		if v.Code == databaseworker.TransactionOK && out.Commit != statecontrol.Committed {
			t.Fatal("commiterased")
		}
		if v.Code == databaseworker.TransactionRejected && out.Commit != v.Commit {
			t.Fatal("rollbackerased")
		}
		if v.Code == 0 && out.Commit != statecontrol.CommitUnknown {
			t.Fatal("partialresponse treatedknown")
		}
	}
	b, status := DurableCommandFailure(installRecovery(statecontrol.Committed))
	if status != 3 || !strings.Contains(string(b), `"commit":"committed"`) || !strings.Contains(string(b), `"cleanup":"unknown"`) {
		t.Fatal("commitknowledge in error output")
	}
}
