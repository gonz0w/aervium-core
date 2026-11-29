// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/statecontrol"
	"reflect"
	"testing"
	"time"
)

func TestInstallPureWireAndDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d, _ := ctx.Deadline()
	var b bytes.Buffer
	if WriteInstallRequest(&b, d) != nil || b.Len() != 9 || b.Bytes()[0] != 'I' {
		t.Fatal("fixedI")
	}
	parsed, e := ReadInstallRequest(bytes.NewReader(b.Bytes()[1:]), ctx)
	if e != nil || !parsed.Equal(d) {
		t.Fatal("originalbound", e)
	}
	for _, raw := range []uint64{0, uint64(d.Add(time.Second).UnixNano()), ^uint64(0)} {
		var bad [8]byte
		binary.BigEndian.PutUint64(bad[:], raw)
		if _, e := ReadInstallRequest(bytes.NewReader(bad[:]), ctx); e == nil {
			t.Fatal("renewed/foreignbound")
		}
	}
	for _, v := range []InstallResult{{TransactionOK, statecontrol.Committed}, {TransactionRejected, statecontrol.RolledBack}, {TransactionRejected, statecontrol.NoCommitAttempt}, {TransactionUnknown, statecontrol.CommitUnknown}, {TransactionUnusable, statecontrol.Committed}} {
		b.Reset()
		if WriteInstallResult(&b, v) != nil {
			t.Fatal(v)
		}
		out, e := ReadInstallResult(&b)
		if e != nil || out != v {
			t.Fatal("result", e)
		}
	}
	b.Reset()
	if WriteInstallResult(&b, InstallResult{TransactionOK, statecontrol.RolledBack}) == nil || WriteInstallResult(&b, InstallResult{TransactionRejected, statecontrol.CommitUnknown}) == nil {
		t.Fatal("falseCommit")
	}
	if DurableActivationAvailable() || len(compiledCatalogExpected()) != 0 {
		t.Fatal("nativegatechanged")
	}
}

type installPureSteps struct {
	calls                               []string
	prepareFail, verifyFail, commitFail bool
	unknown                             bool
}

func (s *installPureSteps) prepare() (statecontrol.Outcome, error) {
	s.calls = append(s.calls, "prepare")
	if s.prepareFail {
		return statecontrol.Outcome{Commit: statecontrol.RolledBack}, statecontrol.ErrRejected
	}
	return statecontrol.Outcome{}, nil
}
func (s *installPureSteps) verify() error {
	s.calls = append(s.calls, "verify")
	if s.verifyFail {
		return errors.New("public drift")
	}
	return nil
}
func (s *installPureSteps) commit() (statecontrol.Outcome, error) {
	s.calls = append(s.calls, "commit")
	if s.commitFail {
		return statecontrol.Outcome{Commit: statecontrol.CommitUnknown}, statecontrol.ErrCommitUnknown
	}
	return statecontrol.Outcome{Commit: statecontrol.Committed}, nil
}
func (s *installPureSteps) abort() (statecontrol.Outcome, error) {
	s.calls = append(s.calls, "abort")
	if s.unknown {
		return statecontrol.Outcome{}, statecontrol.ErrCleanup
	}
	return statecontrol.Outcome{Commit: statecontrol.RolledBack}, nil
}
func TestInstallPureFixedOrderingAndUnknown(t *testing.T) {
	cases := []struct {
		s    installPureSteps
		want []string
		code TransactionCode
	}{{installPureSteps{}, []string{"prepare", "verify", "commit"}, TransactionOK}, {installPureSteps{prepareFail: true}, []string{"prepare"}, TransactionRejected}, {installPureSteps{verifyFail: true}, []string{"prepare", "verify", "abort"}, TransactionRejected}, {installPureSteps{verifyFail: true, unknown: true}, []string{"prepare", "verify", "abort"}, TransactionCleanup}, {installPureSteps{commitFail: true}, []string{"prepare", "verify", "commit"}, TransactionUnknown}}
	for _, c := range cases {
		out := executeSchemaInstall(&c.s)
		if out.Code != c.code || !reflect.DeepEqual(c.s.calls, c.want) {
			t.Fatal("stage order", out, c.s.calls)
		}
	}
}

func TestInstallPureRootOnlyStartupMode(t *testing.T) {
	_, config, d, _ := protocolFixture(t)
	root := localidentity.Credentials{Groups: []uint32{0}}
	binding := InstallerBinding{SystemIdentifier: 88776655, ListenerPID: 49152}
	b, e := InstallRequest(config, root, binding, d)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := readRequest(bytes.NewReader(b), d)
	if e != nil || !plan.install || !plan.administrator || plan.service || !backendPlanValid(plan) {
		t.Fatal("distinctrootroute", e)
	}
	writer := backendFixture(t)
	writer.install = true
	if backendPlanValid(writer) {
		t.Fatal("writerDDL")
	}
	plan.service = true
	if backendPlanValid(plan) {
		t.Fatal("serviceDDL")
	}
	plan.service = false
	plan.installer = InstallerBinding{}
	if backendPlanValid(plan) {
		t.Fatal("unboundrootDDL")
	}
	old, e := InstallerRequest(config, root, binding, d)
	if e != nil {
		t.Fatal(e)
	}
	existing, e := readRequest(bytes.NewReader(old), d)
	if e != nil || existing.install {
		t.Fatal("hidden install inprovision")
	}
	for _, tag := range []string{"CREATE ROLE", "CREATE DATABASE", "DROP TABLE", "ALTER ROLE"} {
		if installDDLTag(tag) {
			t.Fatal("unadmittedtag", tag)
		}
	}
}

func TestInstallPureNullGateBeforeConnection(t *testing.T) {
	_, config, d, _ := protocolFixture(t)
	root := localidentity.Credentials{Groups: []uint32{0}}
	packet, e := InstallRequest(config, root, InstallerBinding{SystemIdentifier: 5, ListenerPID: 7}, d)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	created, captured := 0, 0
	e = serve(ctx, bytes.NewReader(packet), &bytes.Buffer{}, root, func() (localidentity.Credentials, error) { captured++; return root, nil }, func(databasePlan) databaseConnection { created++; return nil })
	if e == nil || created != 0 || captured != 0 {
		t.Fatal("null admission touched originalconnection")
	}
}
