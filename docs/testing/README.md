# Testing

**October 8 follow-up:** the [partitioned OpenBSD checkpoint](M1-openbsd-partitioned-native-evidence-2026-10-08.md)
passes completely at Core `a5a4f68` / Conformance `48d9eee`, with all 139 SDK parents,
68,282 terminal outcomes and 788 client/operator cases verified. The [earlier
FreeBSD checkpoint](M1-local-native-status-2026-10-08.md) keeps its distinct exact
sources. Historical failed attempts remain failed; combined final-candidate and
M1/C1/C2 acceptance remain open.

Core service TDDs and test environment details live here. Black-box AWS compatibility implementation belongs in `aervium-conformance`.

The M2 [typed reader](M2-typed-payload-reader.md) and
[canonical encoders](M2-typed-payload-encoder.md) have isolated byte/crypto evidence.
They do not qualify durable reservations, certificate/row/time admission or
native runtime acceptance.

The [policy pagination native refresh](M1-policy-pagination-native-evidence-2026-10-05.md) and
[aggregate verification summary](M1-policy-pagination-native-evidence-2026-10-05.json) record the latest
verified full native pair, including complete user/role-policy paging. All 788
client/operator cases per OS, component tests and FreeBSD Core race checks pass.
Final release acceptance remains separate. The [role pagination checkpoint](M1-role-pagination-native-evidence-2026-10-04.md) and older dated records retain
their exact sources.
The [2026-10-03 record](M1-native-evidence-2026-10-03.md) preserves
its historical candidates and narrower assertion coverage.

The [2026-10-04 eleven-target fuzz checkpoint](M1-release-fuzz-evidence-2026-10-04.md)
and [aggregate JSON](M1-release-fuzz-evidence-2026-10-04.json) record all eight
Core and three Conformance targets passing in one fresh-cache sequential run,
with 368,727,058 executions. Exact sources, observed mutation duration and
independent source/toolchain/log/corpus checks are recorded; final release
acceptance remains separate.

The [local CPU-capacity investigation](local-native-cpu-capacity-2026-10-07.md)
records the newer merged pair's interrupted one-hour SDK run and the local VM
resource correction. Full native acceptance for that pair remains pending.

The [native owner completion/concurrency slice](M2-native-owner-completion.md) records
deterministic construction/retained-operation ordering with actual installed helpers.
Its scoped evidence leaves broader #106/#107/#105 acceptance open.

The [native owner release/FD-reuse slice](M2-native-owner-release.md) records real
close failures at every owned descriptor and sticky shutdown through copied
operations and discarded-owner GC. Broader native/runtime acceptance remains open.

The [native repeated-lifetime/stale-copy slice](M2-native-owner-cycles.md) records
32 ordinary cycles per role/mode under the 64-FD limit, with every old copy
exercised against later live owners using reused FD numbers. Broader native/runtime
acceptance remains open.

The [fixed native owner partial-source cleanup slice](M2-native-owner-partial.md)
records ordinary failed construction with 0–15 allocation-headroom slots under the 64-FD limit,
complete FD-mask/hook cleanup and fresh admission after fixture headroom restoration.
Failed partial release and broader native/runtime acceptance remain open.

The [real set-ID executable matrix](M2-native-owner-setid.md) covers actual
setuid/setgid exec rejection and ordinary executable controls for both native roles;
broader owner/runtime gates remain open.

The [durable reservation v1 Test Design](../milestones/M2-bootstrap-control-plane/reservation-test-design-v1.md)
contains planned R01–R20 cases, not passing database or Seal evidence. The linked
contract is a bounded schema admission candidate under Core #199.

The M2 [time-state v1 Test Design](../milestones/M2-bootstrap-control-plane/time-state-test-design-v1.md)
lists planned UTC representation, independent watermark, clock/expiry, native
transaction/fault/public and cleanup scenarios under Core #201. No passing
clock/database/runtime acceptance is asserted by this design candidate.

The [isolated UTC time-format component](M2-time-format-components.md) covers
bounded exact pair conversion, ordering and checked positive-second arithmetic
under Core #203. It provides no clock, database, session/TLS or decision-time authority.

The [bookkeeping schema B01–B14 matrix](../milestones/M2-bootstrap-control-plane/bookkeeping-schema-test-design-v1.md)
plans exact catalog/permission/lock and lifecycle evidence for Core #205.
No native SQL case is executed by the design PR; R/T and complete runtime gates
retain their separate acceptance.

The [identity-state schema I01–I16 matrix](../milestones/M2-bootstrap-control-plane/identity-state-schema-test-design-v1.md)
plans exact native relational and independent durable public lifecycle evidence
under Core #207. All cases are unexecuted; isolated codecs, M1 receipts and
merged design documents retain their original scope and do not qualify M2 runtime.

The [packet root launch refusal and replacement](M2-native-packet-root-admission.md)
retains a negative native observation with independent teardown. The exact new
launcher review supplies no primitive or installed/catalog/runtime pass.

The [six-case packet observation and replacement](M2-native-packet-record-semantics.md)
retains failed short-read/empty hypotheses beside four quiet passing subtests and
independent teardown. Corrected source-derived probes remain unexecuted; aggregate
profile and full installed/catalog/runtime acceptance stay open.

The [October 16 failed packet preparation](M2-native-packet-preparation-observation-2026-10-16.md)
retains the exact admitted candidate, initial audit findings and SSH banner
timeout before mutation/upload. All six replacement cases are NOT_RUN; independent
teardown/input checks pass without qualifying native packet acceptance.

The [packet cleanup-scope batch](M2-native-packet-cleanup-scope.md) retains a fresh
fully prepared native attempt: four quiet passes, two body-completed cleanup
failures and independent outer teardown. The exact unexecuted replacement keeps
all descriptor, per-pair and final global-registry obligations.

The [October 16 root packet qualification](M2-native-packet-qualification-2026-10-16.md)
records the exact six-case native PASS plus independent outer cleanup and unchanged
inputs. Earlier failed attempts remain historical; installed entry/FD3/cross-process,
complete catalog/runtime and release acceptance remain separate.

The [configured-target/environment-lock source prefix](M2-storage-admission-prefix.md)
implements the private filesystem/ownership prefix before database admission;
portable lifecycle checks do not qualify its native target/lock or durable workflow.

The [fixed same-identity database worker source](M2-database-worker-source.md)
records the connected custody/connection/guard/cleanup source path and the distinct
unrun native and shared-host aggregate gates.

The [original-root installer custody continuation](M2-installer-admission-source.md)
records the separate source lifetime and native collector input formats, with
aggregate/publication holds and remaining durable/native gates explicit.

The [retained native installer/worker source](M2-installer-native-composition.md) connects original
root/config/targets to cluster/process/auth/socket guards and the fixed worker.
Native qualification, complete catalog and durable provision/restart remain open.

The [durable control transaction source](M2-durable-control-transactions.md) records
concrete fixed SQL and typed row/commit fault coverage toward provision/restart,
with complete hydration, worker routing and native/aggregate acceptance still open.

The [bounded restart composition scope](M2-durable-restart-composition.md) separates pure hydration/worker/parent-routing evidence from unrun native, SQL, positive certificate/private-open and usable-product acceptance.

The [finite atomic provision source scope](M2-fresh-provision-source.md) records staged transaction, bounded command and pure fixture coverage while preserving all unrun durable/native/crypto and aggregate/publication gates.
