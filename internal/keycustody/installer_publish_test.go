// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
	"github.com/gonz0w/aervium-core/internal/secretformat"
)

type pureInstallerWrite struct {
	events []string
	fail   string
	cancel context.CancelFunc
}

func (w *pureInstallerWrite) step(name string) error {
	w.events = append(w.events, name)
	if w.fail == name {
		return errInstallerPublish
	}
	if w.cancel != nil && name == "sync-file" {
		w.cancel()
	}
	return nil
}
func (w *pureInstallerWrite) establish(context.Context) error     { return w.step("ownership-mode-acl") }
func (w *pureInstallerWrite) write(context.Context, []byte) error { return w.step("full-write") }
func (w *pureInstallerWrite) syncFile(context.Context) error      { return w.step("sync-file") }
func (w *pureInstallerWrite) closeWriter(context.Context) error   { return w.step("close-writer") }
func (w *pureInstallerWrite) syncParent(context.Context) error    { return w.step("sync-parent") }
func (w *pureInstallerWrite) retain(context.Context, []byte) error {
	return w.step("readonly-reopen-hash")
}

type pureInstallerFiles struct {
	events   []string
	fail     string
	closeErr error
	closes   int
}

func (f *pureInstallerFiles) step(s string) error {
	f.events = append(f.events, s)
	if f.fail == s {
		return errInstallerPublish
	}
	return nil
}
func (f *pureInstallerFiles) preflight(context.Context) error {
	if e := f.step("key-absent"); e != nil {
		return e
	}
	return f.step("profile-absent")
}
func (f *pureInstallerFiles) create(_ context.Context, k installerArtifact, _ []byte) error {
	if k == installerKey {
		return f.step("create-key")
	}
	return f.step("create-profile")
}
func (f *pureInstallerFiles) revalidate(context.Context) error { return f.step("check") }
func (f *pureInstallerFiles) close() error                     { f.closes++; return f.closeErr }

// Only public preexisting pattern bytes are parsed; no key/certificate creation,
// AEAD, signing, filesystem write, root helper or product process is executed.
func installerPublishPureRing(t *testing.T) *secretformat.KeyRing {
	t.Helper()
	b := []byte(`{"format":"aervium-wrapping-keys","version":1,"keys":[{"id":"000102030405060708090a0b0c0d0e0f","key":"AAECAwQFBg` + `cICQoLDA0O` + `DxAREhMUFR` + `YXGBkaGxwdHh8"}]}` + "\n")
	r, e := secretformat.ParseKeyRing(b)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func installerPublishPureProfile(t *testing.T) *operatorprotocol.Profile {
	t.Helper()
	p, e := operatorprotocol.NewProfile(helperConfig(t), operatorprotocol.ProfileInput{EnvironmentID: "000102030405060708090a0b0c0d0e0f", PublicCADER: []byte{0x30, 0}, AccessKeyID: "AKIA" + "ABCDEFGHIJKLMNOP", SecretAccessKey: "AAECAwQFBg" + "cICQoLDA0O" + "DxAREhMUFR" + "YXGBkaGxwd"})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func installerPublishPureFixture(t *testing.T) (*installerPublisher, *pureInstallerFiles) {
	t.Helper()
	f := &pureInstallerFiles{}
	return &installerPublisher{ctx: installerIdentityPureContext(t), guard: func() error { return nil }, files: f}, f
}

func TestInstallerPublishPureFixedWriteOrderingAndEveryFailure(t *testing.T) {
	want := []string{"ownership-mode-acl", "full-write", "sync-file", "close-writer", "sync-parent", "readonly-reopen-hash"}
	w := &pureInstallerWrite{}
	if installerWriteAll(installerIdentityPureContext(t), w, []byte("synthetic")) != nil || !reflect.DeepEqual(w.events, want) {
		t.Fatal("fixed write/fsync/close/retention order changed")
	}
	for j, name := range want {
		w = &pureInstallerWrite{fail: name}
		if installerWriteAll(installerIdentityPureContext(t), w, []byte("synthetic")) != errInstallerPublish || !reflect.DeepEqual(w.events, want[:j+1]) {
			t.Fatal("failed operation retried or continued")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	w = &pureInstallerWrite{cancel: cancel}
	if installerWriteAll(ctx, w, []byte("synthetic")) != errInstallerPublish || !reflect.DeepEqual(w.events, want[:3]) {
		t.Fatal("expired phase acquired new cleanup/work budget")
	}
}
func TestInstallerPublishPureBothAbsencesBeforeKeyAndTerminalArtifacts(t *testing.T) {
	for _, fail := range []string{"key-absent", "profile-absent", "create-key", ""} {
		p, f := installerPublishPureFixture(t)
		f.fail = fail
		e := p.preflight()
		if fail == "key-absent" || fail == "profile-absent" {
			if e != errInstallerPublish || p.key(installerPublishPureRing(t)) != errInstallerPublish || slices.Contains(f.events, "create-key") {
				t.Fatal("one present/unknown leaf permitted effect")
			}
		} else {
			if e != nil {
				t.Fatal(e)
			}
			e = p.key(installerPublishPureRing(t))
			if fail == "create-key" {
				if e != errInstallerPublish || !p.failed {
					t.Fatal("partial artifact not terminal")
				}
			} else if e != nil || !reflect.DeepEqual(f.events, []string{"key-absent", "profile-absent", "create-key"}) {
				t.Fatal("key preceded both absence checks")
			}
			if p.key(installerPublishPureRing(t)) != errInstallerPublish {
				t.Fatal("exclusive creation replayed")
			}
		}
		if p.close() != nil || f.closes != 1 {
			t.Fatal("definite original close lost")
		}
	}
}
func TestInstallerPublishPurePrivateProfilePrimitiveNoCommitProof(t *testing.T) {
	p, f := installerPublishPureFixture(t)
	profile := installerPublishPureProfile(t)
	if p.profile(profile) != errInstallerPublish || p.preflight() != nil || p.key(installerPublishPureRing(t)) != nil || p.profile(profile) != nil {
		t.Fatal("private fixed file ordering failed")
	}
	if !reflect.DeepEqual(f.events, []string{"key-absent", "profile-absent", "create-key", "create-profile"}) {
		t.Fatal("profile file ordering changed")
	}
	if p.profile(profile) != errInstallerPublish || p.close() != nil {
		t.Fatal("profile replay or close failed")
	}
	// The fixture bypasses no production gate and claims no DB/CA qualification.
	if prepareInstallerPublication(nil) != errInstallerPublish {
		t.Fatal("null activation gate reached acquisition")
	}
}
func TestInstallerPublishPureGuardCancelAndUnknownCloseRetain(t *testing.T) {
	p, _ := installerPublishPureFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p.ctx = ctx
	calls := 0
	p.guard = func() error {
		calls++
		if calls == 2 {
			cancel()
		}
		return nil
	}
	if p.preflight() != errInstallerPublish || !p.failed || p.key(installerPublishPureRing(t)) != errInstallerPublish {
		t.Fatal("late final guard admitted phase")
	}
	if p.close() != nil {
		t.Fatal("joined fake close failed")
	}
	next, f := installerPublishPureFixture(t)
	p = next
	if p.preflight() != nil {
		t.Fatal("preflight failed")
	}
	f.closeErr = errIdentityOwner
	t.Cleanup(func() { forgetIdentityShutdownFixture(p) })
	first, second := p.close(), p.close()
	if !errors.Is(first, errIdentityLifetimeShutdown) || second != first || f.closes != 1 {
		t.Fatal("unknown close not sticky/single")
	}
	identityShutdownRoots.Lock()
	_, held := identityShutdownRoots.held[p]
	identityShutdownRoots.Unlock()
	if !held {
		t.Fatal("uncertain publisher not strongly held")
	}
}
func TestInstallerPublishPureCanonicalBytesAndSelectedBindings(t *testing.T) {
	ring := installerPublishPureRing(t)
	b, e := ring.Encode()
	if e != nil || !installerCanonicalArtifact(installerKey, b) || installerCanonicalArtifact(installerKey, append(slices.Clone(b), ' ')) {
		t.Fatal("canonical ring grammar changed")
	}
	clear(b)
	profile := installerPublishPureProfile(t)
	b, e = profile.Marshal()
	if e != nil || !installerCanonicalArtifact(installerProfile, b) || installerCanonicalArtifact(installerArtifact(9), b) {
		t.Fatal("canonical profile grammar changed")
	}
	clear(b)
	if _, e := installerPublishValues(helperConfig(t), 101, 201); e != nil {
		t.Fatal(e)
	}
	if _, e := installerPublishValues(helperConfig(t), 102, 201); e != errInstallerPublish {
		t.Fatal("writer selection overridden")
	}
}
