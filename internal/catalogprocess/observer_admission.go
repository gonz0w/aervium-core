// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogbytes"
)

// Distinct one-shot observer bridge. Bindings are comparisons to
// independently held records, not native server/parent authority. Root sends the
// PID bound to worker ready; observer receives it only after authenticated packet
// validation and clean EOF. It has no caller-PID or reconstructed-process input. Caller
// owns the endpoint, source guards and original <=5-second wall across cleanup.
func sendObserverAdmission(ctx context.Context, p *packetEndpoint, b bridgeBinding, pid int64) error {
	reject := func() error {
		if p != nil {
			p.fail(false)
			p.closeRaw()
		}
		return errClient
	}
	if p == nil || !liveContext(ctx) || !b.valid() || pid < 1 || pid > 2147483647 {
		return reject()
	}
	d, _ := ctx.Deadline()
	if time.Until(d) > 5*time.Second || d.UnixNano() <= 0 {
		return reject()
	}
	v := map[string]any{"kind": "admit", "seq": int64(0), "fixture_id": b.fixture, "attempt_id": b.attempt, "peer": b.peer, "target_sha256": b.target, "backend_pid": pid, "deadline_unix_ns": d.UnixNano()}
	if p.full {
		v["profile"] = int64(2)
	}
	data, e := catalogbytes.Encode(v, bridgeLimits)
	if e != nil || p.send(ctx, data) != nil || p.shutdown(ctx) != nil {
		return reject()
	}
	return nil
}
func receiveObserverAdmission(ctx context.Context, p *packetEndpoint, b bridgeBinding) (context.Context, context.CancelFunc, int64, error) {
	reject := func() (context.Context, context.CancelFunc, int64, error) {
		if p != nil {
			p.fail(false)
			p.closeRaw()
		}
		return nil, nil, 0, errClient
	}
	if p == nil || !liveContext(ctx) || !b.valid() || p.identity.uid != 0 || p.identity.euid != 0 || p.identity.gid != 0 || p.identity.egid != 0 || len(p.identity.groups) != 1 || p.identity.groups[0] != 0 {
		return reject()
	}
	d, _ := ctx.Deadline()
	if time.Until(d) > 5*time.Second {
		return reject()
	}
	data, e := p.receive(ctx)
	if e != nil || catalogbytes.Validate(data, bridgeLimits) != nil {
		return reject()
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v map[string]any
	keys := 8
	if p.full {
		keys++
	}
	if dec.Decode(&v) != nil || len(v) != keys || v["kind"] != "admit" || v["fixture_id"] != b.fixture || v["attempt_id"] != b.attempt || v["peer"] != b.peer || v["target_sha256"] != b.target {
		return reject()
	}
	if p.full {
		profile, ok := number(v, "profile")
		if !ok || profile != 2 {
			return reject()
		}
	}
	seq, ok := number(v, "seq")
	n, valid := number(v, "backend_pid")
	ns, bounded := number(v, "deadline_unix_ns")
	if !ok || seq != 0 || !valid || n < 1 || n > 2147483647 || !bounded || ns <= 0 || ns > d.UnixNano() {
		return reject()
	}
	// Retain the original wall/monotonic correspondence; never sample a new wall.
	tight := d.Add(time.Duration(ns - d.UnixNano()))
	if !time.Now().Before(tight) {
		return reject()
	}
	work, cancel := context.WithDeadline(ctx, tight)
	if _, e = p.receive(work); e != io.EOF {
		cancel()
		return reject()
	}
	if !liveContext(work) {
		cancel()
		return reject()
	}
	return work, cancel, n, nil
}
