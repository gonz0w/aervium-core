// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"context"
	"os/exec"
	"slices"
	"strconv"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogroles"
)

const childWorkerPath = "/usr/local/libexec/aervium-schema-role-worker-v1"

func childWorkerPeer(peer string) string {
	switch peer {
	case "runtime":
		return "aervium_runtime"
	case "migrator":
		return "aervium_migrator"
	}
	return ""
}

// This command never searches PATH or inherits the environment. Authority still
// comes from the retained child/parent/source/packet guards, not these strings.
func childWorkerCommand(ctx context.Context, peer string) (*exec.Cmd, error) {
	return childWorkerProfileCommand(ctx, peer, false)
}
func childWorkerProfileCommand(ctx context.Context, peer string, full bool) (*exec.Cmd, error) {
	if !inheritedPacketContext(ctx) || childWorkerPeer(peer) == "" {
		return nil, errClient
	}
	d, _ := ctx.Deadline()
	if d.UnixNano() <= 0 {
		return nil, errClient
	}
	path := childWorkerPath
	if full {
		path = fullChildWorkerPath
	}
	c := exec.Command(path, childWorkerPeer(peer), strconv.FormatInt(d.UnixNano(), 10)) // #nosec G204 -- fixed admitted path, two-value peer enum and positive original <=5s deadline; no shell, caller path or environment override. See M2-catalog-child-worker.md.
	c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	c.Dir = "/"
	return c, nil
}

func childWorkerCommandMatches(c *exec.Cmd, peer string, d time.Time) bool {
	return childWorkerProfileCommandMatches(c, peer, d, false)
}
func childWorkerProfileCommandMatches(c *exec.Cmd, peer string, d time.Time, full bool) bool {
	path := childWorkerPath
	if full {
		path = fullChildWorkerPath
	}
	return c != nil && childWorkerPeer(peer) != "" && c.Err == nil && c.Path == path &&
		slices.Equal(c.Args, []string{path, childWorkerPeer(peer), strconv.FormatInt(d.UnixNano(), 10)}) &&
		slices.Equal(c.Env, []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}) && c.Dir == "/" &&
		len(c.ExtraFiles) == 0 && c.SysProcAttr == nil && c.Cancel == nil && c.WaitDelay == 0
}

// Private scheduling seam; native construction below supplies only defaults.
// In particular, a factory return is not evidence that asynchronous Start has
// returned. Keep the registered client until actual Start and post-Start source
// guards join, even when cancellation expires while a callback is pending.
func startChildWorker(ctx context.Context, peer string, guard func(context.Context, string) error, h hooks) (*client, error) {
	return startChildWorkerProfile(ctx, peer, guard, h, false)
}
func startChildWorkerProfile(ctx context.Context, peer string, guard func(context.Context, string) error, h hooks, full bool) (*client, error) {
	if !inheritedPacketContext(ctx) || childWorkerPeer(peer) == "" || guard == nil || h.command == nil || h.start == nil {
		return nil, errClient
	}
	d, _ := ctx.Deadline()
	command, start := h.command, h.start
	h.command = func() (*exec.Cmd, error) {
		if guard(ctx, "before-worker-preparation") != nil || !liveContext(ctx) {
			return nil, errClient
		}
		c, e := command()
		if e != nil || !childWorkerProfileCommandMatches(c, peer, d, full) || !liveContext(ctx) {
			return nil, errClient
		}
		return c, nil
	}
	h.start = func(c *exec.Cmd) error {
		if !childWorkerProfileCommandMatches(c, peer, d, full) || guard(ctx, "before-worker-start") != nil || !liveContext(ctx) || !childWorkerProfileCommandMatches(c, peer, d, full) {
			return errClient
		}
		e := start(c)
		// Check even an uncertain/failed Start. The client owns any actual
		// returned process and independently kills/Waits it on failure.
		g := guard(ctx, "after-worker-start")
		if e != nil || g != nil || !childWorkerProfileCommandMatches(c, peer, d, full) || !liveContext(ctx) {
			return errClient
		}
		return nil
	}
	var c *client
	var e error
	if full {
		c, e = startFullFramedClient(ctx, h)
	} else {
		c, e = startFramedClient(ctx, h)
	}
	if c == nil || e != nil {
		return c, errClient
	}
	<-c.startDone
	c.mu.Lock()
	ok := c.err == nil && c.startReturned && c.process != nil && liveContext(c.ctx)
	c.mu.Unlock()
	if !ok || !liveContext(ctx) {
		c.fail()
		return c, errClient
	}
	return c, nil
}

// One local result only after semantic collection AND final child joins. It is
// still provisional to the independent controller/observer/host/VM predicates.
// Partial Owners/Sessions remain held by bootstrap until its actual close joins.
func (p *childCustody) collect(start func(context.Context) (*client, error)) (result catalogroles.Result, err error) {
	if p == nil || p.state == nil {
		return catalogroles.Result{}, errClient
	}
	defer func() {
		if p.close() != nil || err != nil {
			result = catalogroles.Result{}
			err = errCleanup
		}
	}()
	o, e := p.owner(start)
	if e != nil {
		return result, errClient
	}
	session, e := newFixtureSession(p.state.ctx, o, p.state.full)
	if e != nil {
		if session != nil {
			_ = session.Close()
		}
		return result, errClient
	}
	return collectFixtureProfile(p.state.ctx, childWorkerPeer(p.state.peer), session, p.state.full)
}
