// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"io"
	"slices"
	"sync"
	"time"
)

// Private acquisition boundary only. A supplied packetIO/identity tests local
// ownership and bounds; it NEVER proves kernel/source/parent/installed authority.
// Native caller must bind those independently before using a received packet.
type packetIO interface {
	receive([]byte, []byte) (int, int, int, error)
	send([]byte) (int, error)
	deadline(time.Time) error
	shutdownWrite() error
	close() error
}
type packetBoundWatch struct {
	stop   func() bool
	done   chan struct{}
	cancel context.CancelFunc
}

type packetEndpoint struct {
	mu, readMu, writeMu, deadlineMu               sync.Mutex
	ctx                                           context.Context
	io                                            packetIO
	identity                                      bridgeIdentity
	mark, closeFD                                 func(int) error
	deadline                                      time.Time
	full                                          bool
	counts, bytes                                 [2]int // 0 receive, 1 send
	failed, uncertain, closing, readEOF, writeEOF bool
	bounds                                        []packetBoundWatch
	stop                                          func() bool
	watchDone                                     chan struct{}
	rawOnce, closeOnce                            sync.Once
	rawErr, closeErr                              error
}

var packetRoots = struct {
	sync.Mutex
	held map[*packetEndpoint]struct{}
}{held: make(map[*packetEndpoint]struct{})}

func (*packetEndpoint) String() string     { return "[packet endpoint redacted]" }
func (p *packetEndpoint) GoString() string { return p.String() }

// Register before any asynchronous watch or I/O. Rejected construction leaves
// the raw acquisition with its caller; no transfer occurs without a returned p.
func ownPacketEndpoint(ctx context.Context, raw packetIO, identity bridgeIdentity, mark, closeFD func(int) error) (*packetEndpoint, error) {
	if ctx == nil || ctx.Err() != nil || raw == nil || !identity.valid() || mark == nil || closeFD == nil {
		return nil, errClient
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return nil, errClient
	}
	identity.groups = slices.Clone(identity.groups)
	p := &packetEndpoint{ctx: ctx, io: raw, identity: identity, mark: mark, closeFD: closeFD, deadline: d, watchDone: make(chan struct{})}
	packetRoots.Lock()
	packetRoots.held[p] = struct{}{}
	packetRoots.Unlock()
	p.stop = context.AfterFunc(ctx, func() { defer close(p.watchDone); p.fail(false); p.closeRaw() })
	if raw.deadline(d) != nil || ctx.Err() != nil {
		p.fail(false)
		_ = p.close()
		return p, errCleanup
	}
	return p, nil
}
func (p *packetEndpoint) fail(uncertain bool) {
	p.mu.Lock()
	p.failed = true
	p.uncertain = p.uncertain || uncertain
	p.mu.Unlock()
}
func (p *packetEndpoint) liveLocked() bool {
	return !p.failed && !p.closing && liveContext(p.ctx) && time.Now().Before(p.deadline)
}
func (p *packetEndpoint) bound(ctx context.Context) error {
	p.deadlineMu.Lock()
	defer p.deadlineMu.Unlock()
	p.mu.Lock()
	if ctx == nil || ctx.Err() != nil || !p.liveLocked() {
		p.failed = true
		p.mu.Unlock()
		return errClient
	}
	if d, ok := ctx.Deadline(); ok && d.Before(p.deadline) {
		if len(p.bounds) >= p.boundCap() {
			p.failed = true
			p.mu.Unlock()
			return errClient
		}
		p.deadline = d
		// Retain this monotonic bound beyond the operation's return; later calls
		// cannot renew raw deadlines or remove the earlier attempt-wide timer.
		work, cancel := context.WithDeadline(p.ctx, d)
		done := make(chan struct{})
		stop := context.AfterFunc(work, func() { defer close(done); p.fail(false); p.closeRaw() })
		p.bounds = append(p.bounds, packetBoundWatch{stop, done, cancel})
	}
	d := p.deadline
	p.mu.Unlock()
	// Never hold the failure/status mutex across a provider operation. An
	// independently owned cancellation must still mark terminal and close raw I/O.
	if !time.Now().Before(d) || p.io.deadline(d) != nil {
		p.fail(false)
		return errClient
	}
	p.mu.Lock()
	valid := p.liveLocked()
	p.mu.Unlock()
	if !valid {
		p.fail(false)
		return errClient
	}
	return nil
}
func (p *packetEndpoint) account(dir, n int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.liveLocked() || n <= 0 || n > bridgePacketBytes || p.counts[dir] >= p.packetCap() || n > p.byteCap()-p.bytes[dir] {
		p.failed = true
		return errClient
	}
	p.counts[dir]++
	p.bytes[dir] += n
	return nil
}

// Each caller cancellation owns a watch as well as the retained original bound.
// Join its callback before returning, so an earlier canceled Query cannot leave
// packet I/O alive until the original five-second timer.
func (p *packetEndpoint) operation(ctx context.Context) func() error {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); p.fail(false); p.closeRaw() })
	return func() error {
		if stop() {
			close(done)
		}
		<-done
		p.mu.Lock()
		valid := p.liveLocked()
		p.mu.Unlock()
		if ctx.Err() != nil || !valid {
			p.fail(false)
			p.closeRaw()
			return errClient
		}
		return nil
	}
}
func (p *packetEndpoint) receive(ctx context.Context) (out []byte, err error) {
	if !p.readMu.TryLock() {
		p.fail(false)
		p.closeRaw()
		return nil, errClient
	}
	defer p.readMu.Unlock()
	if ctx == nil {
		p.fail(false)
		p.closeRaw()
		return nil, errClient
	}
	finish := p.operation(ctx)
	defer func() {
		if finish() != nil {
			out = nil
			err = errClient
		}
	}()
	if p.bound(ctx) != nil {
		p.closeRaw()
		return nil, errClient
	}
	p.mu.Lock()
	ended := p.readEOF
	p.mu.Unlock()
	if ended {
		p.fail(false)
		p.closeRaw()
		return nil, errClient
	}
	var data [bridgePacketBytes + 1]byte
	var control [packetAncillaryBytes]byte
	n, on, flags, e := p.io.receive(data[:], control[:])
	impossible := on < 0 || on > len(control)
	if on < 0 {
		on = 0
	}
	if on > len(control) {
		on = len(control)
	}
	r := packetAncillary(control[:on], flags)
	if impossible {
		r.invalid = true
		r.uncertain = true
	}
	r.discard(p.mark, p.closeFD) // always before any payload/error/identity return
	if r.uncertain {
		p.fail(true)
	}
	// Source-derived distinction only: zero-length EOR is an empty record and
	// rejects. Native qualification must establish shutdown flags on this ABI.
	if n == 0 && on == 0 && flags == 0 && (e == nil || e == io.EOF) {
		p.mu.Lock()
		valid := p.liveLocked()
		if valid {
			p.readEOF = true
		}
		p.mu.Unlock()
		if valid {
			return nil, io.EOF
		}
	}
	if e != nil || n <= 0 || n > bridgePacketBytes || flags != packetEOR || r.invalid || !r.identity.same(p.identity) || p.account(0, n) != nil {
		p.fail(r.uncertain)
		p.closeRaw()
		return nil, errClient
	}
	return append([]byte(nil), data[:n]...), nil
}
func (p *packetEndpoint) send(ctx context.Context, b []byte) (err error) {
	if !p.writeMu.TryLock() {
		p.fail(false)
		p.closeRaw()
		return errClient
	}
	defer p.writeMu.Unlock()
	if ctx == nil {
		p.fail(false)
		p.closeRaw()
		return errClient
	}
	finish := p.operation(ctx)
	defer func() {
		if finish() != nil {
			err = errClient
		}
	}()
	if p.bound(ctx) != nil {
		p.closeRaw()
		return errClient
	}
	p.mu.Lock()
	ended := p.writeEOF
	p.mu.Unlock()
	if ended || p.account(1, len(b)) != nil {
		p.fail(false)
		p.closeRaw()
		return errClient
	}
	n, e := p.io.send(b)
	p.mu.Lock()
	valid := p.liveLocked()
	p.mu.Unlock()
	if e != nil || n != len(b) || !valid {
		p.fail(false)
		p.closeRaw()
		return errClient
	}
	return nil
}
func (p *packetEndpoint) shutdown(ctx context.Context) (err error) {
	if !p.writeMu.TryLock() {
		p.fail(false)
		p.closeRaw()
		return errClient
	}
	defer p.writeMu.Unlock()
	if ctx == nil {
		p.fail(false)
		p.closeRaw()
		return errClient
	}
	finish := p.operation(ctx)
	defer func() {
		if finish() != nil {
			err = errClient
		}
	}()
	if p.bound(ctx) != nil {
		p.closeRaw()
		return errClient
	}
	p.mu.Lock()
	ended := p.writeEOF
	p.mu.Unlock()
	if ended || p.io.shutdownWrite() != nil {
		p.fail(false)
		p.closeRaw()
		return errClient
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.liveLocked() {
		p.failed = true
		return errClient
	}
	p.writeEOF = true
	return nil
}
func (p *packetEndpoint) closeRaw() {
	p.rawOnce.Do(func() {
		p.rawErr = p.io.close()
		if p.rawErr != nil {
			p.fail(true)
		}
	})
}
func (p *packetEndpoint) close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closing = true
		p.mu.Unlock()
		p.closeRaw() // wake before joining blocked I/O
		p.readMu.Lock()
		p.writeMu.Lock()
		p.deadlineMu.Lock()
		if p.stop() {
			close(p.watchDone)
		}
		<-p.watchDone
		for _, w := range p.bounds {
			if w.stop() {
				close(w.done)
			}
			<-w.done
			w.cancel()
		}
		p.mu.Lock()
		uncertain := p.uncertain
		failed := p.failed
		p.mu.Unlock()
		p.deadlineMu.Unlock()
		p.writeMu.Unlock()
		p.readMu.Unlock()
		if !uncertain {
			packetRoots.Lock()
			delete(packetRoots.held, p)
			packetRoots.Unlock()
		}
		if uncertain || failed {
			p.closeErr = errCleanup
		}
	})
	return p.closeErr
}
