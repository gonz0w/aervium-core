// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package catalogprocess

import (
	"context"
	"github.com/gonz0w/aervium-core/internal/roleobserver"
	"net"
)

// Fixed native providers and driver only. No installed entrypoint or native
// execution; complete FD/stdio/profile/binary/measurement review remains required.
func collectNativeChildObserver(ctx context.Context, peer string) (childObserverResult, error) {
	return collectNativeChildObserverProfile(ctx, peer, false)
}
func collectNativeFullChildObserver(ctx context.Context, peer string) (childObserverResult, error) {
	return collectNativeChildObserverProfile(ctx, peer, true)
}
func collectNativeChildObserverProfile(ctx context.Context, peer string, full bool) (childObserverResult, error) {
	var p *childCustody
	var e error
	if full {
		p, e = newNativeFullChildCustody(ctx, "observer", peer)
	} else {
		p, e = newNativeChildCustody(ctx, "observer", peer)
	}
	if e != nil {
		return childObserverResult{}, errInstalled
	}
	var socket *observerSocket
	return p.observeDriver(childObserverOps{
		dial: func(work context.Context) (net.Conn, error) {
			var e error
			socket, e = newNativeObserverSocket(work, p.state.sources.state.target)
			if socket == nil {
				return nil, e
			}
			return socket, e
		},
		driver: roleobserver.Observe,
		guard: func(work context.Context, stage string) error {
			if socket == nil {
				if stage == "before-observer-dial" {
					return nil
				}
				return errInstalled
			}
			return socket.guard(work)
		},
		close: func() error {
			if socket == nil {
				return nil
			}
			return socket.finish()
		},
	})
}
