// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/gonz0w/aervium-core/internal/catalogroles"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
	"strings"
)

func startFullFramedClient(ctx context.Context, h hooks) (*client, error) {
	return start(ctx, h, &catalogworker.FullArrival{}, false)
}
func (c *client) fullProfile() bool { _, ok := c.arrival.(*catalogworker.FullArrival); return ok }
func (c *client) nextProfileCommand() []byte {
	if c.fullProfile() {
		b, _ := catalogworker.FullCommand(c.command)
		return b
	}
	if c.command < 0 || c.command >= 5 {
		return nil
	}
	return []byte{"0123C"[c.command]}
}
func (c *client) profileCommandCount() int {
	if c.fullProfile() {
		return catalogworker.FullQueries + 1
	}
	return 5
}
func (c *client) profileCanCommand(b []byte) bool {
	if a, ok := c.arrival.(*catalogworker.FullArrival); ok {
		return a.CanFullCommand(b)
	}
	return len(b) == 1 && (c.arrival == nil || c.arrival.CanCommand(b[0]))
}
func (c *client) profileCommit(b []byte) bool {
	if a, ok := c.arrival.(*catalogworker.FullArrival); ok {
		return a.CommitFull(b) == nil
	}
	return len(b) == 1 && (c.arrival == nil || c.arrival.Commit(b[0]) == nil)
}
func fullCommandLabel(b []byte) (string, bool) {
	for i := 0; i <= catalogworker.FullQueries; i++ {
		want, _ := catalogworker.FullCommand(i)
		if bytes.Equal(b, want) {
			return hex.EncodeToString(want), true
		}
	}
	return "", false
}

const fullChildWorkerPath = "/usr/local/libexec/aervium-schema-full-worker-v1"

const fullBridgePackets = 40
const fullBridgeBytes = fullBridgePackets * bridgePacketBytes

func (m *bridgeMachine) packetCap() int {
	if m.full {
		return fullBridgePackets
	}
	return bridgePackets
}
func (m *bridgeMachine) byteCap() int {
	if m.full {
		return fullBridgeBytes
	}
	return bridgeLifetimeBytes
}
func (m *bridgeMachine) commandCap() int {
	if m.full {
		return catalogworker.FullQueries + 1
	}
	return 5
}
func (m *bridgeMachine) commandLabelAt(i int) string {
	if m.full {
		label, _ := catalogworker.FullCommandLabel(i)
		return label
	}
	if i < 0 || i >= 5 {
		return ""
	}
	return string("0123C"[i])
}
func (m *bridgeMachine) commandBytesValid(b []byte) bool {
	if m.full {
		_, ok := fullCommandLabel(b)
		return ok
	}
	return len(b) == 1 && bytes.ContainsRune([]byte("0123C"), rune(b[0]))
}
func (m *bridgeMachine) labelBytes(b []byte) string {
	if m.full {
		return hex.EncodeToString(b)
	}
	return string(b)
}
func (m *bridgeMachine) admitFields() int {
	if m.full {
		return 8
	}
	return 7
}
func (m *bridgeMachine) admitProfile(v map[string]any) bool {
	if !m.full {
		_, present := v["profile"]
		return !present
	}
	n, ok := number(v, "profile")
	return ok && n == 2
}
func newProfileBridge(ctx context.Context, b bridgeBinding, ids [2]bridgeIdentity, full bool) (*bridgeMachine, error) {
	m, e := newHostBridge(ctx, b, ids)
	if m != nil {
		m.full = full
	}
	return m, e
}
func (p *packetEndpoint) packetCap() int {
	if p.full {
		return fullBridgePackets
	}
	return bridgePackets
}
func (p *packetEndpoint) byteCap() int {
	if p.full {
		return fullBridgeBytes
	}
	return bridgeLifetimeBytes
}
func (p *packetEndpoint) boundCap() int {
	if p.full {
		return 2*fullBridgePackets + 2
	}
	return 18
}
func ownFullPacketEndpoint(ctx context.Context, raw packetIO, identity bridgeIdentity, mark, closeFD func(int) error) (*packetEndpoint, error) {
	p, e := ownPacketEndpoint(ctx, raw, identity, mark, closeFD)
	if e == nil {
		p.mu.Lock()
		p.full = true
		p.mu.Unlock()
	}
	return p, e
}
func newFullPacketDialogue(ctx context.Context, ep *packetEndpoint, local bridgeDirection, b bridgeBinding, ids [2]bridgeIdentity, guard func(context.Context, string) error) (*packetDialogue, error) {
	return makeProfileDialogue(ctx, ep, local, b, ids, guard, nil, true)
}
func newHostFullFixture(ctx context.Context, h hostFixtureHooks) (*hostFixture, error) {
	f, e := newHostFixture(ctx, h)
	if f != nil {
		f.full = true
	}
	return f, e
}
func newFixtureSession(ctx context.Context, o catalogworker.Owner, full bool) (*catalogworker.Session, error) {
	if full {
		return catalogworker.NewFull(ctx, o)
	}
	return catalogworker.New(ctx, o)
}
func collectFixtureProfile(ctx context.Context, peer string, s *catalogworker.Session, full bool) (catalogroles.Result, error) {
	if !full {
		return catalogroles.Collect(ctx, peer, s)
	}
	r, e := catalogscope.CollectFull(ctx, peer, s)
	return catalogroles.Result{Bytes: r.Bytes, SHA256: r.SHA256}, e
}

// Full candidates are untrusted canonical PUBLIC metadata. Validation supplies
// neither runtime expectations nor parent/process/native admission.
const fullCandidateBytes = 4 * 1024 * 1024

func (s *rootProcessState) candidateCap() int {
	if s.full && s.kind == "owner" {
		return fullCandidateBytes
	}
	return 1005
}
func (s *rootProcessState) parseCandidate(b []byte) (catalogroles.Result, error) {
	if !s.full {
		return rootRoleCandidate(b, s.peer)
	}
	if (s.peer != "runtime" && s.peer != "migrator") || len(b) < 1 || len(b) > fullCandidateBytes || catalogscope.ValidateFull(b) != nil {
		return catalogroles.Result{}, errClient
	}
	return catalogroles.Result{Bytes: bytes.Clone(b), SHA256: sha256.Sum256(b)}, nil
}
func fullInstalledCustodyPath(p, kind string) bool {
	if kind == "content" && (p == fullChildBundlePath || p == fullChildSeedPath || p == fullChildTargetPath) {
		return true
	}
	for _, path := range fullInstalledToolPaths {
		if kind == "content" && p == path {
			return true
		}
	}
	if kind != "directory" || p == "" || p[0] != '/' {
		return false
	}
	if p == "/var/run/aervium-schema-full" {
		return true
	}
	for _, path := range append([]string{fullChildBundlePath, fullChildSeedPath}, fullInstalledToolPaths[:]...) {
		if strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func newClientOutput(arrival outputGuard) []byte {
	size := outputBytes
	if _, full := arrival.(*catalogworker.FullArrival); full {
		size = catalogworker.FullOutputBytes
	}
	return make([]byte, size)
}

func sourceTargetNamespace(path string) bool {
	return path == "/var/run/aervium-schema-role" || path == "/var/run/aervium-schema-full"
}
