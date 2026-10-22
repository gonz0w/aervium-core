// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto"
	"testing"
	"time"
)

// Literal scheduling and public-point copies only. No listeners, signal setup,
// TLS handshake, signer crypto, native sources, credentials or database run.
func TestDurableStartPureSingleShutdownAndAdmission(t *testing.T) {
	state := &durableStartState{signer: newRuntimeSignJoin()}
	if !state.admit() || !state.accepting.Load() {
		t.Fatal("admission")
	}
	first, e := state.captureShutdown(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	state.latchStop()
	if state.admit() || state.accepting.Load() || state.live.Load() {
		t.Fatal("stoprevived")
	}
	again, e := state.captureShutdown(context.Background())
	if e != nil || again != first {
		t.Fatal("shutdownrenewed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = startShutdownDeadline(ctx, time.Now()); e == nil {
		t.Fatal("cancelrenewal")
	}
	o := &durableServiceOwner{}
	if o.closeRuntimeBound(time.Now().Add(-time.Nanosecond)) != errIdentityLifetimeShutdown {
		t.Fatal("expiredclose")
	}
}
func TestDurableStartPureActualSignerJoinLatch(t *testing.T) {
	j := newRuntimeSignJoin()
	if j.begin() {
		t.Fatal("startupenabled")
	}
	if !j.activate() {
		t.Fatal("activate")
	}
	if !j.begin() {
		t.Fatal("firstbegin")
	}
	if !j.begin() {
		t.Fatal("secondbegin")
	}
	done := j.stop()
	select {
	case <-done:
		t.Fatal("unjoined")
	default:
	}
	if j.begin() {
		t.Fatal("newsignafterstop")
	}
	j.end()
	select {
	case <-done:
		t.Fatal("oneunjoined")
	default:
	}
	j.end()
	select {
	case <-done:
	default:
		t.Fatal("missingjoin")
	}
	if j.stop() != done {
		t.Fatal("secondjoin")
	}
}
func TestDurableStartPurePublicRefusalAndBeforeEffectRefusal(t *testing.T) {
	s := &durableTLSSigner{}
	if s.Public() != nil {
		t.Fatal("emptypublic")
	}
	if p, e := s.Sign(nil, make([]byte, 32), crypto.SHA256); e == nil || p != nil {
		t.Fatal("unownedcrypto")
	}
	if p, e := s.Sign(nil, nil, crypto.SHA256); e == nil || p != nil {
		t.Fatal("baddigest")
	}
	var o *durableServiceOwner
	if _, e := o.runtimeTLSCertificate(); e == nil {
		t.Fatal("nilcertificate")
	}
}

func TestDurableStartPureStartupStopPublicationBarrier(t *testing.T) {
	for _, stopFirst := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		state := &durableStartState{originalCancel: cancel}
		if stopFirst {
			state.latchStop()
			if ctx.Err() == nil || state.publishOwner(&durableServiceOwner{}) {
				t.Fatal("stoppedstartupcontinued")
			}
		} else {
			if !state.publishOwner(&durableServiceOwner{}) {
				t.Fatal("publish")
			}
			state.latchStop()
			if ctx.Err() != nil {
				t.Fatal("shutdowncanceledoriginal")
			}
		}
		cancel()
	}
}

func TestDurableStartPureTLSAdmissionSharesStopBarrier(t *testing.T) {
	for _, stopFirst := range []bool{true, false} {
		state := &durableStartState{}
		j := newRuntimeSignJoin()
		if j.begin() {
			t.Fatal("prestartupprivateuse")
		}
		if !state.publishSigner(j) {
			t.Fatal("publishsigner")
		}
		if stopFirst {
			state.latchStop()
			if state.admit() || j.begin() {
				t.Fatal("stoplost")
			}
		} else {
			if !state.admit() || !j.begin() {
				t.Fatal("admission")
			}
			state.latchStop()
			if j.begin() {
				t.Fatal("newsignafterstop")
			}
			select {
			case <-j.stop():
				t.Fatal("activeunjoined")
			default:
			}
			j.end()
			select {
			case <-j.stop():
			default:
				t.Fatal("activejoin")
			}
		}
	}
}
