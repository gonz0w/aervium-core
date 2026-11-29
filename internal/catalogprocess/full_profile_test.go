// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/gonz0w/aervium-core/internal/catalogscope"
	"github.com/gonz0w/aervium-core/internal/catalogworker"
	"os"
	"strings"
	"testing"
	"time"
)

// Literal PUBLIC metadata and private synchronous machines only. No pipe,
// exec.Start, socket, crypto, native holder or source fixture is acquired.
func TestFullQualificationPureBridge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ids := identitiesTest()
	m, e := newProfileBridge(ctx, bridgeBinding{strings.Repeat("a", 32), strings.Repeat("b", 32), "runtime", strings.Repeat("c", 64)}, [2]bridgeIdentity{ids[0], ids[1]}, true)
	if e != nil {
		t.Fatal(e)
	}
	feedTest(t, m, bridgeRoot, "admit", map[string]any{"deadline_unix_ns": m.deadline.UnixNano(), "target_sha256": m.binding.target, "profile": 2})
	feedTest(t, m, bridgeOwner, "opened", map[string]any{"backend_pid": 4321})
	for i := 0; i <= 36; i++ {
		b, _ := catalogworker.FullCommand(i)
		label, ok := fullCommandLabel(b)
		if !ok || label != m.commandLabelAt(i) || !m.commandBytesValid(b) {
			t.Fatal("command", i)
		}
		feedTest(t, m, bridgeOwner, "permit", map[string]any{"command": label, "deadline_unix_ns": m.deadline.UnixNano()})
		feedTest(t, m, bridgeRoot, "permitted", map[string]any{"command": label, "deadline_unix_ns": m.deadline.UnixNano()})
	}
	feedTest(t, m, bridgeOwner, "joined", map[string]any{"backend_pid": 4321, "deadline_unix_ns": m.deadline.UnixNano()})
	if m.closeHalf(bridgeOwner) != nil {
		t.Fatal("ownerEOF")
	}
	feedTest(t, m, bridgeRoot, "observed", map[string]any{"backend_pid": 4321})
	if m.closeHalf(bridgeRoot) != nil || !m.complete() || m.counts != [2]int{39, 39} {
		t.Fatal("full bounded joins", m.counts)
	}
	// An ambiguous byte 'C' cannot stand for query index19; Q\x13 is distinct.
	if !m.commandBytesValid([]byte{'Q', 19}) || m.commandBytesValid([]byte{'Q', 36}) || m.commandBytesValid([]byte{'0'}) || m.commandLabelAt(19) == m.commandLabelAt(36) {
		t.Fatal("foreign/legacy command")
	}
	legacy := bridgeTest(t)
	if legacy.accept(bridgeRoot, packetTest(t, legacy, bridgeRoot, "admit", map[string]any{"deadline_unix_ns": legacy.deadline.UnixNano(), "target_sha256": legacy.binding.target, "profile": 2}), legacy.identities[0]) == nil {
		t.Fatal("fullprofile into legacy")
	}
}
func TestFullQualificationPureSourcesAndEntry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d, _ := ctx.Deadline()
	for _, peer := range []string{"runtime", "migrator"} {
		c, e := childWorkerProfileCommand(ctx, peer, true)
		if e != nil || !childWorkerProfileCommandMatches(c, peer, d, true) || childWorkerCommandMatches(c, peer, d) || c.Process != nil {
			t.Fatal("fixed command")
		}
		c.Args[1] = "other"
		if childWorkerProfileCommandMatches(c, peer, d, true) {
			t.Fatal("caller substitution")
		}
	}
	for _, p := range []string{fullChildBundlePath, fullChildSeedPath, fullChildTargetPath, fullInstalledToolPaths[3]} {
		if !fullInstalledCustodyPath(p, "content") || fullInstalledCustodyPath(p+"/evil", "content") {
			t.Fatal("fixed full path")
		}
	}
	if fullInstalledCustodyPath("/usr/local/share/aervium-schema-fullish", "directory") {
		t.Fatal("prefix alias")
	}
	if !sourceTargetNamespace("/var/run/aervium-schema-full") || !sourceTargetNamespace("/var/run/aervium-schema-role") || sourceTargetNamespace("/var/run/aervium-schema-fullish") {
		t.Fatal("exact targetnamespace profile")
	}
	// These fixed entries refuse the missing original finite context BEFORE any
	// native syscall, command, random ID, source read or callback can begin.
	if p, e := newNativeFullChildCustody(context.Background(), "owner", "runtime"); p != nil || e == nil {
		t.Fatal("native entry")
	}
	if _, e := collectNativeFullChild(context.Background(), "runtime"); e == nil {
		t.Fatal("native collector")
	}
	if p, e := newNativeFullInstalledSources(context.Background(), "", ""); p != nil || e == nil {
		t.Fatal("native source")
	}
	if p, e := newHostFullController(context.Background(), controllerOps{}); p != nil || e == nil {
		t.Fatal("hostcontroller context")
	}
	if p, e := newFullRootProcess(context.Background(), "owner", "runtime", rootProcessOps{}); p != nil || e == nil {
		t.Fatal("rootprocess context")
	}
	if p, e := newHostFullFixture(context.Background(), hostFixtureHooks{}); p != nil || e == nil {
		t.Fatal("hostfixture metadata")
	}
	if s, e := newChildSourcesProfile(context.Background(), nil, true); s != nil || e == nil {
		t.Fatal("sources callback")
	}
	if c, e := startChildWorkerProfile(context.Background(), "runtime", nil, hooks{}, true); c != nil || e == nil {
		t.Fatal("start metadata")
	}
	if _, e := newFullPacketDialogue(context.Background(), nil, bridgeRoot, bridgeBinding{}, [2]bridgeIdentity{}, nil); e == nil {
		t.Fatal("dialogue context")
	}
}
func TestFullQualificationPureCandidate(t *testing.T) {
	// Reading checked-in invented PUBLIC metadata is not an operational fixture.
	b, e := os.ReadFile("../databaseworker/testdata/catalog-invented-public.json")
	if e != nil {
		t.Fatal(e)
	}
	var f struct {
		Descriptor json.RawMessage `json:"descriptor"`
	}
	if json.Unmarshal(b, &f) != nil {
		t.Fatal("literal public source")
	}
	var canonical bytes.Buffer
	if json.Compact(&canonical, f.Descriptor) != nil {
		t.Fatal("JSON")
	}
	data := append(canonical.Bytes(), '\n')
	state := &rootProcessState{full: true, peer: "runtime", kind: "owner"}
	r, e := state.parseCandidate(data)
	if e != nil || !bytes.Equal(r.Bytes, data) || state.candidateCap() != fullCandidateBytes {
		t.Fatal("full public candidate", e)
	}
	r.Bytes[0] = 'x'
	if data[0] != '{' {
		t.Fatal("alias")
	}
	if _, e = state.parseCandidate(append(data, 'x')); e == nil {
		t.Fatal("trailing candidate")
	}
	if _, e = rootRoleCandidate(data, "runtime"); e == nil {
		t.Fatal("full into legacy")
	}
}

func TestFullQualificationPureClientLargeDelivery(t *testing.T) {
	// Exercise actual stdout pre-delivery/storage with a synchronous byte reader;
	// no file descriptor, process, goroutine or native factory is invoked.
	index := -1
	var q catalogscope.QuerySpec
	for i := 0; i < 36; i++ {
		spec, _ := catalogscope.FullQuerySpec(i, false)
		total := 0
		for _, c := range spec.Columns {
			if c.OID == 25 {
				total += c.MaxBytes
			}
		}
		if total > 20000 {
			index = i
			q = spec
			break
		}
	}
	if index < 0 {
		t.Fatal("large fixed source row missing")
	}
	names := make([]string, len(q.Columns))
	cells := make([]any, len(q.Columns))
	for i, col := range q.Columns {
		names[i] = col.Name
		switch col.OID {
		case 25:
			if strings.HasSuffix(col.Name, "_hex") {
				cells[i] = strings.Repeat("ab", col.MaxBytes/2)
			} else {
				cells[i] = "public"
			}
		case 16:
			cells[i] = false
		case 20:
			cells[i] = int64(0)
		}
	}
	encode := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return append(b, '\n')
	}
	data := append(encode(map[string]any{"kind": "columns", "columns": names}), encode(map[string]any{"kind": "row", "cells": cells})...)
	data = append(data, []byte("{\"kind\":\"end\"}\n")...)
	if len(data) <= 16384 {
		t.Fatal("not a large delivery")
	}
	arrival := &catalogworker.FullArrival{}
	ready := encode(map[string]any{"kind": "ready", "backend_pid": 4321, "profile": 2})
	if _, e := arrival.Observe(ready); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < index; i++ {
		command, _ := catalogworker.FullCommand(i)
		if arrival.CommitFull(command) != nil {
			t.Fatal("prior command")
		}
		spec, _ := catalogscope.FullQuerySpec(i, false)
		priorNames := make([]string, len(spec.Columns))
		for j, c := range spec.Columns {
			priorNames[j] = c.Name
		}
		prior := append(encode(map[string]any{"kind": "columns", "columns": priorNames}), []byte("{\"kind\":\"end\"}\n")...)
		if _, e := arrival.Observe(prior); e != nil {
			t.Fatal(e)
		}
	}
	command, _ := catalogworker.FullCommand(index)
	if arrival.CommitFull(command) != nil {
		t.Fatal("large command")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reader := bytes.NewReader(data)
	c := &client{ctx: ctx, cancel: cancel, deadline: time.Now().Add(time.Second), arrival: arrival, data: newClientOutput(arrival), changed: make(chan struct{}), outDone: make(chan struct{})}
	c.ends[2] = &endpoint{}
	c.h.read = func(_ *os.File, b []byte) (int, error) { return reader.Read(b) }
	c.stdout()
	if c.received != len(data) || !bytes.Equal(c.data[:c.received], data) || len(c.data) != catalogworker.FullOutputBytes {
		t.Fatal("large accepted output truncated", c.received, len(data))
	}
	// Early EOF remains a failure: stored public bytes cannot manufacture joins.
	if c.err == nil {
		t.Fatal("partial source claimed complete")
	}
}
