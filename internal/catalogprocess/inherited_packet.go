// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"sync"
	"time"
)

// Private child-side lifetime only. An inherited socket and caller-supplied
// identity do not establish the installed parent/source/entry profile. A future
// installed caller must establish those independently before binding or dialing.
type inheritedPacketHandle interface {
	mark() error
	inspect() error
	wrap() (packetIO, error)
	close() error // original only; the returned packetIO owns the duplicate
}
type inheritedPacketOps struct {
	adopt         func() (inheritedPacketHandle, error)
	mark, closeFD func(int) error
}
type inheritedPacket struct{ state *inheritedPacketState }
type inheritedPacketState struct {
	mu, opMu                   sync.Mutex
	ctx                        context.Context
	parent                     context.Context
	cancel                     context.CancelFunc
	handle                     inheritedPacketHandle
	ops                        inheritedPacketOps
	raw                        packetIO
	endpoint                   *packetEndpoint
	original                   packetOriginalClose
	failed, uncertain, closing bool
	bound                      bool
	stop                       func() bool
	wallDone                   chan struct{}
	closeOnce                  sync.Once
	closeErr                   error
}

var inheritedPacketRoots = struct {
	sync.Mutex
	held map[*inheritedPacketState]struct{}
}{held: make(map[*inheritedPacketState]struct{})}

func (*inheritedPacket) String() string     { return "[inherited packet redacted]" }
func (p *inheritedPacket) GoString() string { return p.String() }

func inheritedPacketContext(ctx context.Context) bool {
	if !liveContext(ctx) {
		return false
	}
	d, _ := ctx.Deadline()
	return time.Until(d) <= 5*time.Second
}
func newInheritedPacket(ctx context.Context, ops inheritedPacketOps) (*inheritedPacket, error) {
	if !inheritedPacketContext(ctx) || ops.adopt == nil || ops.mark == nil || ops.closeFD == nil {
		return nil, errClient
	}
	work, cancel := context.WithCancel(ctx)
	s := &inheritedPacketState{ctx: work, parent: ctx, cancel: cancel, ops: ops, wallDone: make(chan struct{})}
	p := &inheritedPacket{s}
	inheritedPacketRoots.Lock()
	inheritedPacketRoots.held[s] = struct{}{}
	inheritedPacketRoots.Unlock() // retain before the first provider call
	s.stop = context.AfterFunc(work, func() { defer close(s.wallDone); s.fail() })
	s.opMu.Lock()
	var e error
	s.handle, e = ops.adopt()     // retain even a partial failed adoption
	s.uncertain = s.handle == nil // initiated adoption without a retained handle has no confirmed close
	if e == nil && s.handle != nil && s.live() {
		e = s.handle.mark() // before wrapping or any application child Start
		if e == nil && s.live() {
			e = s.handle.inspect()
		} else {
			e = errClient
		}
	} else {
		e = errClient
	}
	s.opMu.Unlock()
	if e != nil || !s.live() {
		s.fail()
		_ = p.close()
		return p, errCleanup
	}
	return p, nil
}
func (s *inheritedPacketState) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.failed && !s.closing && liveContext(s.ctx)
}
func (s *inheritedPacketState) fail() {
	s.mu.Lock()
	s.failed = true
	p := s.endpoint
	s.mu.Unlock()
	s.cancel()
	if p != nil {
		p.fail(false)
		p.closeRaw()
	}
}

// Bind once after independent parent/source admission. This comparison is not
// that authority. Only a complete root profile is eligible as the remote peer.
func (p *inheritedPacket) bind(parent bridgeIdentity) (*packetEndpoint, error) {
	return p.bindProfile(parent, false)
}
func (p *inheritedPacket) bindProfile(parent bridgeIdentity, full bool) (*packetEndpoint, error) {
	if p == nil || p.state == nil {
		return nil, errClient
	}
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return nil, errClient
	}
	defer s.opMu.Unlock()
	reject := func() (*packetEndpoint, error) { s.fail(); return nil, errClient }
	if !s.live() || s.bound || !parent.valid() || parent.uid != 0 || parent.euid != 0 || parent.gid != 0 || parent.egid != 0 || len(parent.groups) != 1 || parent.groups[0] != 0 {
		return reject()
	}
	s.bound = true // consume before duplication; failure never permits a retry
	if s.handle.inspect() != nil || !s.live() {
		return reject()
	}
	var e error
	s.raw, e = s.handle.wrap()
	if e != nil || s.raw == nil {
		// A failed initiated duplicate is not a confirmed clean nil acquisition.
		s.uncertain = true
		return reject()
	}
	if !s.live() {
		return reject()
	}
	var endpoint *packetEndpoint
	if full {
		endpoint, e = ownFullPacketEndpoint(s.ctx, s.raw, parent, s.ops.mark, s.ops.closeFD)
	} else {
		endpoint, e = ownPacketEndpoint(s.ctx, s.raw, parent, s.ops.mark, s.ops.closeFD)
	}
	s.mu.Lock()
	s.endpoint = endpoint
	s.mu.Unlock()
	if e != nil || endpoint == nil || !s.live() {
		return reject()
	}
	if s.original.run(s.handle.close) != nil {
		s.uncertain = true
		return reject()
	}
	if !s.live() || s.handle.inspect() != nil {
		return reject()
	}
	return endpoint, nil
}
func (p *inheritedPacket) guard(stage string) error {
	if p == nil || p.state == nil {
		return errClient
	}
	s := p.state
	if !s.opMu.TryLock() {
		s.fail()
		return errClient
	}
	defer s.opMu.Unlock()
	if !s.live() || s.handle == nil {
		s.fail()
		return errClient
	}
	// The dialogue's final guard follows its actual endpoint close. Do not
	// inspect a closed/reusable FD: join the endpoint's cached close instead.
	closed := false
	if s.endpoint != nil {
		s.endpoint.mu.Lock()
		closed = s.endpoint.closing
		s.endpoint.mu.Unlock()
	}
	var e error
	if closed {
		if stage != "final-dialogue" && stage != "after-observer-endpoint-close" {
			s.fail()
			return errClient
		}
		e = s.endpoint.close()
	} else {
		e = s.handle.inspect()
	}
	if e != nil || !s.live() {
		s.fail()
		return errClient
	}
	return nil
}
func (p *inheritedPacket) close() error {
	if p == nil || p.state == nil {
		return errClient
	}
	s := p.state
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		ep := s.endpoint
		s.mu.Unlock()
		if ep != nil {
			ep.closeRaw() // wake I/O before joining methods
		}
		if s.stop() {
			close(s.wallDone)
		}
		s.cancel()
		<-s.wallDone
		s.opMu.Lock() // a blocked adopt/mark/inspect/wrap must actually return
		defer s.opMu.Unlock()
		if s.endpoint != nil {
			_ = s.endpoint.close() // protocol failure differs from uncertain close
			s.endpoint.mu.Lock()
			s.uncertain = s.uncertain || s.endpoint.uncertain
			s.endpoint.mu.Unlock()
		} else if s.raw != nil && s.raw.close() != nil {
			s.uncertain = true
		}
		if s.handle != nil && s.original.run(s.handle.close) != nil {
			s.uncertain = true
		}
		s.mu.Lock()
		failed := s.failed
		deadline, _ := s.parent.Deadline()
		s.mu.Unlock()
		if s.endpoint != nil {
			s.endpoint.mu.Lock()
			if s.endpoint.deadline.Before(deadline) {
				deadline = s.endpoint.deadline
			}
			s.endpoint.mu.Unlock()
		}
		failed = failed || !liveContext(s.parent) || !time.Now().Before(deadline)
		if s.uncertain || failed {
			s.closeErr = errCleanup
		}
		if !s.uncertain {
			inheritedPacketRoots.Lock()
			delete(inheritedPacketRoots.held, s)
			inheritedPacketRoots.Unlock()
		}
	})
	return s.closeErr
}
