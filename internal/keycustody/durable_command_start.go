// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-core/internal/databaseworker"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

type runtimePortsSource interface {
	privateRuntimePorts(context.Context, localidentity.Credentials) (uint16, uint16, error)
}

func (o *durableServiceOwner) runtimePorts(ctx context.Context) (iam, sts uint16, result error) {
	if o == nil || !o.operation.TryLock() {
		return 0, 0, errIdentityOwner
	}
	defer o.operation.Unlock()
	if o.private == nil || o.ops == nil {
		return 0, 0, errIdentityOwner
	}
	o.ops.request = ctx
	defer func() { o.ops.request = nil }()
	result = o.private.state.run(true, func(work context.Context) error {
		original, ok := o.ops.durablePrivateOperations.(durableOriginalOperations)
		if !ok {
			return errIdentityOwner
		}
		h, creds, e := original.handler()
		if e != nil {
			return e
		}
		source, ok := h.(runtimePortsSource)
		if !ok {
			return errIdentityOwner
		}
		iam, sts, e = source.privateRuntimePorts(work, creds)
		return e
	})
	return
}

type durableStartState struct {
	admission        sync.Mutex
	stopped          bool
	shutdownDeadline time.Time
	constructed      bool
	originalCancel   context.CancelFunc
	owner            *durableServiceOwner
	listeners        []net.Listener
	servers          []*http.Server
	exits            []chan error
	signer           *runtimeSignJoin
	accepting        atomic.Bool
	live             atomic.Bool
}

func (r *durableStartState) latchStop() {
	r.admission.Lock()
	defer r.admission.Unlock()
	r.stopped = true
	if r.signer != nil {
		r.signer.stop()
	}
	if !r.constructed && r.originalCancel != nil {
		r.originalCancel()
	}
	r.accepting.Store(false)
	r.live.Store(false)
}

// Publish construction under the SAME stop latch. A stop that wins cancels
// startup immediately; a positively published owner keeps its original context
// for one bounded graceful shutdown instead of inventing a replacement lease.
func (r *durableStartState) publishOwner(owner *durableServiceOwner) bool {
	r.admission.Lock()
	defer r.admission.Unlock()
	r.owner = owner
	if r.stopped {
		return false
	}
	r.constructed = true
	return true
}
func (r *durableStartState) publishSigner(j *runtimeSignJoin) bool {
	r.admission.Lock()
	defer r.admission.Unlock()
	if j == nil {
		return false
	}
	if r.stopped || r.signer != nil {
		j.stop()
		return false
	}
	r.signer = j
	return true
}
func (r *durableStartState) admit() bool {
	r.admission.Lock()
	defer r.admission.Unlock()
	if r.stopped || r.signer == nil || !r.signer.activate() {
		return false
	}
	r.live.Store(true)
	r.accepting.Store(true)
	return true
}
func (r *durableStartState) captureShutdown(ctx context.Context) (time.Time, error) {
	r.admission.Lock()
	defer r.admission.Unlock()
	if !r.shutdownDeadline.IsZero() {
		return r.shutdownDeadline, nil
	}
	d, e := startShutdownDeadline(ctx, time.Now())
	if e != nil {
		return time.Time{}, e
	}
	r.shutdownDeadline = d
	return d, nil
}
func (r *durableStartState) retain() error {
	r.latchStop()
	if r.signer != nil {
		r.signer.stop()
	}
	retainIdentityShutdown(r)
	return errIdentityLifetimeShutdown
}
func startShutdownDeadline(ctx context.Context, now time.Time) (time.Time, error) {
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, errIdentityLifetimeShutdown
	}
	d := now.Add(5 * time.Second)
	if parent, ok := ctx.Deadline(); ok && parent.Before(d) {
		d = parent
	}
	if !now.Before(d) {
		return time.Time{}, errIdentityLifetimeShutdown
	}
	return d, nil
}
func (r *durableStartState) shutdown(ctx context.Context, d time.Time) error {
	r.latchStop()
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(d) {
		return r.retain()
	}
	work, cancel := context.WithDeadline(ctx, d)
	defer cancel()
	var signs <-chan struct{}
	if r.signer != nil {
		signs = r.signer.stop()
	}
	// Drain existing bounded requests instead of canceling their active authority
	// into a new shutdown budget. No listener/Sign admission survives the latch.
	for _, server := range r.servers {
		if server.Shutdown(work) != nil {
			return r.retain()
		}
	}
	for _, listener := range r.listeners {
		if e := listener.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			return r.retain()
		}
	}
	for _, exit := range r.exits {
		select {
		case e := <-exit:
			if e != nil && !errors.Is(e, http.ErrServerClosed) {
				return r.retain()
			}
		case <-work.Done():
			return r.retain()
		}
	}
	if signs != nil {
		select {
		case <-signs:
		case <-work.Done():
			return r.retain()
		}
	}
	if !time.Now().Before(d) || ctx.Err() != nil || r.owner == nil || r.owner.closeRuntimeBound(d) != nil {
		return r.retain()
	}
	return nil
}

// A foreground source path with actual owned sockets and fixed handler routing.
// All native/activation gates still refuse before construction; no test invokes
// signal registration, listeners, TLS, private signing, or this running service.
func startInstalled(ctx context.Context, path string) error {
	if !databaseworker.DurableActivationAvailable() || ctx == nil || ctx.Err() != nil {
		return errIdentityOwner
	}
	// The fixed command owns this original custody context from BEFORE acquisition.
	// External stop notification never replaces/revives an existing owner lease.
	original, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	stop := make(chan struct{})
	watchDone := make(chan struct{})
	state := &durableStartState{originalCancel: cancel}
	go func() {
		defer close(watchDone)
		select {
		case <-signals:
			_, _ = state.captureShutdown(original)
			state.latchStop()
			close(stop)
		case <-ctx.Done():
			_, _ = state.captureShutdown(original)
			state.latchStop()
			close(stop)
		case <-original.Done():
			state.latchStop()
			close(stop)
		}
	}()
	defer func() { cancel(); <-watchDone }()
	select {
	case <-stop:
		return errIdentityOwner
	default:
	}
	owner, e := newDurableServiceOwner(original, path)
	if e != nil {
		return e
	}
	if !state.publishOwner(owner) {
		return state.retain()
	}
	failed := func() error {
		d, e := state.captureShutdown(original)
		if e != nil {
			return state.retain()
		}
		if state.shutdown(original, d) != nil {
			return state.retain()
		}
		return errIdentityOwner
	}
	select {
	case <-stop:
		return failed()
	default:
	}
	iam, sts, e := owner.runtimePorts(original)
	if e != nil {
		return failed()
	}
	certificate, e := owner.runtimeTLSCertificate()
	if e != nil {
		return failed()
	}
	signer, ok := certificate.PrivateKey.(*durableTLSSigner)
	if !ok || signer.joins == nil {
		return failed()
	}
	if !state.publishSigner(signer.joins) {
		return failed()
	}
	handler, e := owner.stsReadHandler()
	if e != nil {
		return failed()
	}
	iamHandler, e := owner.iamHandler()
	if e != nil {
		return failed()
	}
	// Claim each maintenance operation under the existing stop admission latch.
	// Its captured five-second request context precedes any later stop deadline;
	// stopping prevents another claim while the admitted one may positively join.
	exportOnce := func() error {
		state.admission.Lock()
		if state.stopped {
			state.admission.Unlock()
			return errAuditExportBusy
		}
		work, done := context.WithTimeout(original, 5*time.Second)
		state.admission.Unlock()
		defer done()
		return owner.exportAudit(work)
	}
	if e = exportOnce(); e != nil {
		return failed()
	}
	// Keep certificates pinned to the original endpoint leaf; the custom signer
	// revalidates current held endpoint/time/SQL before returning each signature.
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}
	requestCtx, requestCancel := context.WithCancel(original)
	defer requestCancel()
	failureNotice := make(chan struct{}, 2)
	for _, port := range []uint16{iam, sts} {
		select {
		case <-stop:
			return failed()
		default:
		}
		listener, e := net.Listen("tcp4", "127.0.0.1:"+strconv.FormatUint(uint64(port), 10))
		if e != nil {
			return failed()
		}
		state.listeners = append(state.listeners, listener)
		isSTS := port == sts
		server := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return requestCtx }, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !state.accepting.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			if r.URL != nil && r.URL.Path == "/livez" {
				if state.live.Load() {
					w.WriteHeader(http.StatusOK)
				} else {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
				return
			}
			// This is reachable only after genuine native activation, original
			// startup admission and the first positively joined export pass.
			if r.URL != nil && r.URL.Path == "/readyz" {
				if !databaseworker.DurableActivationAvailable() || !state.live.Load() || owner.private.state.failed.Load() {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
				} else {
					w.WriteHeader(http.StatusOK)
				}
				return
			}
			if isSTS {
				handler.ServeHTTP(w, r)
			} else {
				iamHandler.ServeHTTP(w, r)
			}
		})}
		state.servers = append(state.servers, server)
		exit := make(chan error, 1)
		state.exits = append(state.exits, exit)
		go func() { exit <- server.Serve(tls.NewListener(listener, config.Clone())); failureNotice <- struct{}{} }()
	}
	if owner.checkActiveMaterial(original) != nil {
		return failed()
	}
	select {
	case <-stop:
		return failed()
	default:
	}
	if !state.admit() {
		return failed()
	}
	// One fixed foreground maintenance cadence uses the original service owner.
	// Contention skips a not-admitted tick; an admitted export failure is terminal,
	// never an automatic replay. Stop and Serve exit still consume one shutdown.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	running := true
	for running {
		select {
		case <-stop:
			running = false
		case <-failureNotice:
			return failed()
		case <-ticker.C:
			if e = exportOnce(); e != nil && !errors.Is(e, errAuditExportBusy) {
				return failed()
			}
		}
	}
	d, e := state.captureShutdown(original)
	if e != nil {
		return state.retain()
	}
	if e = state.shutdown(original, d); e != nil {
		return e
	}
	requestCancel()
	return nil
}
