# M2 protected-role host fixture integration

Date: 2026-10-13. Bounded delivery: [Core #241](https://github.com/gonz0w/aervium-core/issues/241),
parent [schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Base: admitted Core PR #240, merge `f099fb17fc8593c31f31e52a6e381c5e0ab5d7cb`.
Authority: [fixture-control contract](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md)
and [FC01–FC14 Test Design](../milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-test-design-v1.md).
[Candidate receipt](M2-catalog-role-fixture-integration-2026-10-13.json).

## Delivered composition and evidence boundary

Private `catalogprocess` components compose the merged client, Arrival, Session
and role mapper with one retained host fixture, concrete host Owner, bounded
bridge state machine, strict observer output and independent teardown scheduling.
Both peers produce the existing 1005-byte synthetic golden role slice. Candidates
remain provisional until both peers and final fixture teardown/guards join.
No exported/product/native constructor accepts supplied credentials, callbacks,
PID, errno or receipt as source/kernel/server/VM authority. Test seams require an
explicit synthetic profile. They run actual host subprocesses/file pipes/Wait;
the bridge, kernel/source guards, server and VM authority remain synthetic.

One original <=five-second peer budget starts before factories/launch. Five
permit/ack pairs tighten the retained monotonic bound before commands 0/1/2/3/C;
serialized wall deadlines cannot renew it. Earlier Session.Query deadlines also
reach permits and terminal watches. The outer <=30-second wall starts before
collection and triggers independent terminal teardown. It never grants release.

The controller reserves at most four opening slots, one worker and observer per
sequential peer, with one active attempt. These are **logical reservations**, not
measured native database connections. A failure consumes its slot and cannot
retry or replace an observer. Owner.Finish verifies ready-PID linkage, actual
worker joins, strict observer Start/Wait/EOF/empty-stderr/closed proof, then the
synthetic ESRCH observation and full bridge-close callback join. Parsed PIDs are
never signalled. Uncertain callbacks/process cleanup retain strong roots; GC,
copying, late nil results and guest-process Wait cannot release failed custody.
The only registry reset is controlled test cleanup after real obligations join.

## Isolated observer driver and derived budgets

`tools/catalog-role-observer.py` copies a whitelist of Core sources and the
nested qualification module into a fresh workspace. It supplies a library and
host integration tests, **no controller/owner/observer executable or installed
native profile**. The product module and frozen worker module remain unchanged.
The observer uses the already-admitted pgx v5.11.0, four runtime external modules
and fifteen selected external modules. Archive/notice pins, effective imports,
source scans and library cross-build hashes are checked separately. No pool,
fallback, cancellation dial, alternate address, ambient PG/home configuration,
TLS or authentication exchange is admitted. A supplied exclusively owned socket
is a driver test boundary, not native target/HBA acquisition authority.

| Observer boundary | Inclusive cap / accepted shape | Enforcement and test scope |
| --- | --- | --- |
| Raw RX / TX | 4096 / 2048 bytes | Before driver prefetch; actual exact/one-over raw transfers, sticky terminal history |
| Response body / frames | 1024 bytes / 64 frames | Fixed scratch/header check before driver length/count decoding; independent protocol faults, synthetic frame-counter boundary |
| Startup | AuthNone; positive int32 PID; <=16 unique status entries, <=256 bytes each, name <=64/value <=128; server_version 18.6; Ready I | Independent server encoder; no credential/source claim from startup |
| Control exchange | SET x2/I, BEGIN/T, SET LOCAL x2/T, SELECT 1/T, SET LOCAL x2/T, ROLLBACK/I | Fixed read-only repeatable-read transaction; remaining timeout never increases |
| Absence result | One `backend_present`, OID 16, text format, one scalar `f` | Fixed pg_stat_activity positive minimal int32 PID slot; missing/extra/NULL/true/type/format/count/length/trailing faults reject |
| Output | Three canonical LF frames, <=512 each, <=1536 total | ready/absent/closed; closed only after rollback, CleanupDone, sticky raw close and prefetch accounting join |
| Bridge | 1024 bytes/packet, eight packets and 8192 bytes per direction | Seven successful packets each direction; independent canonical/route/phase/credential-body faults; synthetic exact/one-over counters clearly separated |

The observer RX budget covers the allowed startup status inventory (<=3212
bytes with sixteen maximum name/value entries (16 x 199 + 9 + 13 + 6)) plus a normal control/result exchange
only when their combined lifetime fits 4096. Individually permitted status sizes
never guarantee admission of an over-budget complete exchange. TX limits include
startup, all six fixed setup/query/rollback commands and termination. Native
measured byte/frame/CPU/RSS/socket bounds still require their own receipts.

The builder runs focused observer unit and actual-driver subprocess integration,
race, vet, staticcheck, gosec and source govulncheck, then produces Darwin/arm64
and FreeBSD/amd64/arm64 **library archives** with CGO disabled. Archives are not
installed executable digests or native execution. Existing `go-quality.sh` calls
this builder after the unchanged worker builder; no workflow or selector changes.

## Observed host subsets and remaining cases

| FC mapping | Observed host subset | Still required |
| --- | --- | --- |
| FC01–FC04 / PO01–PO05 / BK01/03/05 | Synthetic admission/credential-body validation, canonical budgets, route/sequence/phase rejection; actual worker receive/command lifecycle | Native source/ABI/seqpacket/SCM_CREDS2, ancillary descriptors, identity/FD/exec inventory |
| FC05–FC07 / PO06–PO09 / BK06/08 | Original and earlier Query deadline retention, real joins, held bridge/source/permit/observer callbacks, copied Finish, GC and metadata rejection | Complete native stall/descendant/descriptor and all-stage matrices |
| FC08–FC10 / PO11 / BK03/04/06/07/08 | Real admitted observer driver against independently encoded fake PostgreSQL; strict response/close/output, no extra dial, sequential four-slot accounting | Real SQL/HBA/server disappearance, syscall ESRCH/PID reuse, socket/admin accounting and allocation/RSS measurements |
| FC11–FC14 / PO10/12 / BK09/10 / RS01/06/09 | Independent teardown while host factory held, actual guest-like child Wait, both-peer synthetic golden, final teardown join, sticky failure/redaction | Actual VM/SSH/key/cluster/process teardown, two installations/distinct role OIDs, full provenance and native resource/acceptance |

These mappings are selected subsets, not complete FC/PO/BK cases. Full native
FC01–FC14, PO01–PO12, BK01–BK10, RS01–RS09, C01–C14 and M01–M16 remain open.
Native catalog baseline and new installed binary/profile authority remain null.
Historical worker/query/module/fixture receipts and their failed/skipped limits
are preserved. The worker's existing FreeBSD/amd64 authority stays 14,323,979 bytes,
SHA-256 `c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603`;
this batch does not install or execute it natively.

## Candidate checks and retained failures

The receipt binds implementation/test/builder sources, isolated copied sources,
effective graph/notices/library artifacts, tool pins and exact local log hashes.
Required foundation checks and focused component/race/build/static/security
checks accompany the signed/DCO PR. Required exact-head CI and maintainer review
are tracked in the PR; issue #241 remains open until admitted merge.

Retain the initial deadline regression failure (wall-to-monotonic sampling jitter),
staticcheck SA4000 test-expression failure, omitted fake-server startup setting,
and real observer wrapper-tail RX race. Fix the original monotonic anchor,
separate copied-Finish observations, independent fake startup and wrapper read
join respectively. Separate passing candidate logs supersede no historical record;
no analyzer/race waiver is used. Historical G602/native SQL/Python/expat failures
and skips remain unchanged.

Before native entry, separately review #76 inherited builder upkeep and implement/
review the real installed controller/helper/observer acquisition, credentials,
source custody, ABI, binary/budget/profile and supervisor VM/SSH restrictions.
No VM is reused, service enabled, deployment performed or AWS call made here.
AWS comparison and dedicated native AMD64 measured performance remain deferred.

## Earlier Query deadline correction after CI resume

The original signed candidate `dcc1368cbffd98f16164fd39572029dd8906471f`
failed `TestFixtureEarlierQueryPermitRemainsTerminal` in
[required CI run 38420998350](https://github.com/gonz0w/aervium-core/actions/runs/38420998350)
after the stopped Core runner was restarted. Its local passing logs remain
historical; they do not override that CI failure. The runner's legacy repository
URL and current URL resolve to the same private repository and registration;
no service installation, registration or protection change was needed.

The bridge now retains an earlier caller context's actual monotonic deadline
before serializing the permit. Mapping its wall timestamp through a different
attempt clock sample could otherwise make the recorded bound slightly later.
Clock disagreement that would extend the wall bound rejects. A new deterministic
regression checks retention before serialization, exact permit/ack preservation
and no renewal by a later context; the existing real Session.Query regression
checks terminal expiry and held fixture custody. Repeated focused ordinary/race
checks and complete affected-package race verification accompany the correction.
[Supplemental candidate receipt](M2-catalog-role-fixture-deadline-correction-2026-10-13.json)
binds its changed sources and preserves the failed head/log. The original receipt,
isolated observer/worker authority and native limitations remain unchanged.

## Later authenticated child observer composition

[Core #290](https://github.com/gonz0w/aervium-core/issues/290) adds the
[child/driver lifetime and current source/build receipt](M2-catalog-child-observer.md)
through the same isolated module. Its explicit Core source/import inventory
expands, with external modules/notices and the frozen worker unchanged. It adds
unexecuted composed-library/test artifacts, without converting this historical
host fixture evidence into native socket/entry/SQL/OS or full acceptance.
