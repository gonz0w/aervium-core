# Release fuzz inventory and acceptance

Approved scope: [TDD section 12](../milestones/M1-compatibility-identity/TDD.md),
tracked in [Core issue #18](https://github.com/gonz0w/aervium-core/issues/18).
M2's added byte parsers follow its [approved first-slice TDD](../milestones/M2-bootstrap-control-plane/TDD.md)
and [component scope](M2-secret-format-components.md), tracked in
[Core #80](https://github.com/gonz0w/aervium-core/issues/80).
The [portable configuration/target component](M2-config-components.md), tracked
in [Core #86](https://github.com/gonz0w/aervium-core/issues/86), adds M2 grammar
and lexical separation coverage. The [local identity components](M2-local-identity-components.md),
tracked in [Core #92](https://github.com/gonz0w/aervium-core/issues/92), add two
bounded inventory/observation comparison targets. These are component/harness tests with synthetic
inputs. They make no AWS calls
and do not start the developer TLS process.

The [typed payload reader](M2-typed-payload-reader.md), tracked in
[Core #153](https://github.com/gonz0w/aervium-core/issues/153), adds a read-only
authenticated plaintext/type target under the admitted payload v1 design.
The [isolated encoders](M2-typed-payload-encoder.md), tracked in
[Core #155](https://github.com/gonz0w/aervium-core/issues/155), expand that same
target with canonical input/frame and authenticated round-trip assertions.
The [canonical catalog byte component](M2-catalog-byte-components.md), tracked
in [Core #219](https://github.com/gonz0w/aervium-core/issues/219), adds bounded
canonical validation/digest and an independent encoder oracle. The inventory
now includes the [protected-role wire guards](M2-catalog-role-wire-guards.md),
tracked in [Core #227](https://github.com/gonz0w/aervium-core/issues/227), whose
independent framed-input target brings Core to sixteen targets. The
[private worker adapter](M2-catalog-role-worker-adapter.md), under
[Core #229](https://github.com/gonz0w/aervium-core/issues/229), adds a seventeenth
Core target for bounded canonical private frames. Earlier receipts retain their
historical scopes. The [portable operator protocol](M2-operator-protocol.md),
under [Core #113](https://github.com/gonz0w/aervium-core/issues/113), adds three
profile/request/detached-state targets under OP-P01–OP-P07, bringing Core to twenty
targets. These pure fixtures establish no installation or runtime authority.

## Target inventory and assertions

| Repository/package | Target | Requirement families and coverage |
| --- | --- | --- |
| Core internal/sigv4 | FuzzAuthorization | IAM-SIGV4-002: bounded authorization-header parsing |
| Core internal/sigv4 | FuzzCanonicalQuery | IAM-SIGV4-001: canonical query encoding/sorting |
| Core internal/queryapi | FuzzQueryDecode | M1-QUERY-002: ambiguous/invalid Query input admission |
| Core internal/queryapi | FuzzXMLResponses | M1-QUERY-001 / M1-ERROR-001: actual IAM user/role/policy, STS identity and IAM/STS sender/receiver error envelopes; exact token tree, namespace, status/headers and text round trips |
| Core internal/policy | FuzzPolicy | IAM-POLICY-002: bounded strict policy parsing |
| Core internal/policy | FuzzTrust | STS-TRUST-001: bounded strict trust parsing |
| Core internal/policy | FuzzResourceARN | IAM-ID-001 / IAM-POLICY-001/002: independent exact-resource grammar oracle, name/path boundaries, JSON-safe policy admission and exact-resource/account isolation |
| Core internal/identity | FuzzMarker | IAM-PAGE-001: arbitrary decoding plus valid cursor round trips, altered payload/tag rejection, wrong operation/filter bindings and independent process-key rejection |
| Core internal/secretformat | FuzzKeyRing | M2-KEY-002 byte subset: bounded arbitrary JSON; fixed errors/no partial rings; accepted input canonicalization, bounded stream reparse and stable encoding |
| Core internal/secretformat | FuzzEnvelope | M2-KEY-001 byte subset: seven admitted vector seeds and arbitrary envelope/purpose; bounded authenticated plaintext or fixed rejection/no partial output; accepted nonce/ciphertext/tag mutations and wrong environment/account/record reject |
| Core internal/secretformat | FuzzTypedPayload | M2-PAYLOAD-001 isolated codec subset: authenticated arbitrary plaintext, canonical typed-result reconstruction, encoder input/frame and authenticated round trips, fixed rejection/no partial output, wrong authenticated outer purpose, changed tag/record rejection and valid P-256 output; no certificate or durable reservation claim |
| Core internal/durableconfig | FuzzConfig | M2-CONFIG-001 / M2-TARGET-001 portable subsets: bounded byte/stream admission, fixed rejection/no partial configuration, stable detached values, fixed filenames and independent whole-component separation oracle |
| Core internal/localidentity | FuzzInventory | M2-ID-001/002 portable subsets: bounded public passwd/group/NSS parsing, fixed rejection/no partial inventory or plan, byte/stream parity, stable expectations and independent primary/explicit membership policy oracle |
| Core internal/localidentity | FuzzObservations | M2-ID-003 byte-comparison subset: arbitrary supplied stdout in each of eighteen enumeration/keyed slots, single-slot/complete comparison parity, unknown-slot rejection, fixed errors and independent known-fixture complete-row/member oracle; no native helper/custody claim |
| Core internal/catalogbytes | FuzzCanonicalBytes | M2-UPGRADE-002/OPS-002/BUDGET-001 byte subsets: bounded strict canonical ASCII JSON, fixed rejection/no digest, exact LF-bound digest and independent standard-library encoder agreement; no native semantic/profile/startup claim |
| Core internal/catalogwire | FuzzResponseFrames | M2-UPGRADE-002/OPS-002/BUDGET-001 isolated wire subsets: bounded fixed response sequence, exact metadata/scalar fields, no rejected frame forwarding, sticky redacted errors, fragmentation and independent field decoder; no SQL/driver/native/startup claim |
| Core internal/catalogworker | FuzzPrivateFrames | M2-STATE-002/UPGRADE-002/OPS-002/BUDGET-001 private-frame subsets: bounded canonical exact-key/type/phase parsing, fixed rejection/no partial frame and independent JSON decode/re-encode oracle; no actual worker/driver/process/server/native claim |
| Core internal/operatorprotocol | FuzzOperatorProfile | OP-P02/06/07 canonical profile parsing, fixed rejection/no partial profile, independent ordered-field/base32/base64/URL/context oracle and detached input/output bytes; no actual CA or secret binding |
| Core internal/operatorprotocol | FuzzOperatorRequest | OP-P01/03/06/07 arbitrary config/action/path/environment, fixed rejection/no partial request, independent control-path/result binding and original config preservation after caller mutation |
| Core internal/operatorprotocol | FuzzOperatorSnapshot | OP-P04/05/06 independent phase-prefix table, arbitrary presence enums and numeric bounds, fixed rejection/no partial classification, sticky retained failure and uncertain cleanup; no observed native state |
| Conformance internal/probe | FuzzUniqueJSON | M1-QUERY-002 / M1-AUDIT-001: bounded protected-fixture duplicate-key/nesting admission |
| Conformance internal/probe | FuzzQueryErrorEnvelope | M1-ERROR-001 / M1-QUERY-002: bounded synthetic error XML admission with service, code, status-class/type and request-ID binding; introduced by [Conformance PR #29](https://github.com/gonz0w/aervium-conformance/pull/29) |
| Conformance internal/probe | FuzzQuerySuccessEnvelope | M1-QUERY-001: bounded independent synthetic success XML admission for all 23 scoped operations, required fields, UTC dates, pagination and listener/action/status/request-ID bindings; introduced by [Conformance PR #31](https://github.com/gonz0w/aervium-conformance/pull/31) |

The error-envelope Conformance target was maintainer-reviewed and merged in Query
error-check PR #29 at `d443899fa46dfd2d79d1ca6fc7dddbf1c06ea916`. Its [focused contract](https://github.com/gonz0w/aervium-conformance/blob/4636687598df42c50073fdc15d965291b25ad327/docs/testing/query-error-contract.md)
documents exact current-developer assertions and their limits. It exercises only
synthetic client-side XML admission, not product serialization, a live failure
response or AWS equivalence. Core imports and network calls are absent.

The success-envelope target was maintainer-reviewed and merged in Conformance
PR #31 at `a293d412956522c79a4196cf4a3ad1faa7af7878`, adding the eleventh inventory entry. Its
[focused contract](https://github.com/gonz0w/aervium-conformance/blob/a293d412956522c79a4196cf4a3ad1faa7af7878/docs/testing/query-success-contract.md)
separates wire admission from decoded SDK value relationships and documents its
harness limits. It uses independent synthetic fixtures without Core imports or
network calls. Its [recorded ten-minute checkpoint](M1-query-success-fuzz-evidence-2026-10-04.md) passed
on the exact merged sources, with fresh-cache source/toolchain/corpus verification.
The aggregate evidence was maintainer-reviewed/merged in [Core PR #31](https://github.com/gonz0w/aervium-core/pull/31)
at `a8d8ec02f6576d7ded1bc9e40689e7851cd03ac1`; Conformance checkpoint docs merged
in [PR #32](https://github.com/gonz0w/aervium-conformance/pull/32) at
`d0f4df4c52c9ebac53eca4da20d092f039475fd0`. Final-candidate acceptance remains pending.

XML fuzzing maps arbitrary bytes to valid XML 1.0 text independently of the
serializer, then exercises the product response writers. It checks the entire
token tree rather than ignoring unknown fields during struct decoding. Invalid
UTF-8, Query values and unsupported model fields retain their existing admission
tests; this target does not claim those inputs are accepted over the API. ARN
fuzzing uses the approved single-account IAM user/role grammar; it does not add
partitions, resource types, wildcard paths or variable expansion.

All inputs, bootstrap IDs and marker state are synthetic. Marker key differences
are component fixtures, not a public inspection or signing bypass. Existing
policy/trust targets remain primarily parser safety coverage; dedicated grammar
and authorization tests supply their semantic assertions.

## PR and release runs

`make go-quality` runs all twenty Core targets for 30 seconds each with pinned Go
and at most four fuzz workers. Conformance separately runs FuzzUniqueJSON for
10 seconds and FuzzQueryErrorEnvelope/FuzzQuerySuccessEnvelope for 30 seconds
each with four workers.
Passing these bounded runs does not close the ten-minute release gate.

The twelve M2 entries are new component targets. No historical eleven-target M1
receipt qualifies them. Keep M1-only release evidence on its eleven entries;
a completed M2 first-slice checkpoint must add all twelve new targets for twenty-three in
total (at least 230 mutation minutes). Native custody and durable reservation
tests remain separate from byte-parser fuzzing.

For release evidence, use reviewed clean exact Core and Conformance candidates
and equal reviewed toolchain/module/archive pins. Core's current patch is
[Go 1.27.3](../engineering/go-1.27.3-security-review.md); another repository must
be independently updated/reviewed before paired evidence. In each repository, invoke its own
wrapper from that repository's root. Run each inventory target separately:

```sh
sh tools/go.sh mod verify
sh tools/go.sh version
sh tools/go.sh test ./internal/policy -run '^$' -fuzz '^FuzzResourceARN$' -fuzztime=10m -parallel=4 -timeout=15m
```

Repeat with each package/target above, including all three Conformance targets.
Run sequentially with bounded workers, not eleven concurrent four-worker commands.
The M1 eleven-target checkpoint requires at least 110 minutes of actual fuzz time, plus compile,
seed and minimization overhead. Configure an outer deadline that allows ten
minutes of fuzzing per target plus startup/minimization overhead; do not treat a
command killed by its deadline or a short seed-only run as a pass.

Before running, record exact clean tracked SHAs, source/seed-corpus hashes,
toolchain/archive hashes, module-lock hashes, native OS/architecture and patch
level, worker count and whether the fuzz cache starts empty or contains a
separately recorded prior corpus. Go's generated cache corpus is additional
input; identify its provenance rather than confusing it with tracked seeds.
For each target, record start/end, requested and observed fuzz duration,
execution count, exit status and crash/minimization outcome. Publish only
aggregate results and reviewed source/corpus digests, without raw fuzz payloads,
credentials or private fixtures.

Any failure blocks acceptance. Review the private synthetic crash locally,
minimize it and add a regression under the stable requirement family before a
fresh recorded run. Keep failed evidence distinct from the successful retry.
Do not delete a newly generated testdata/fuzz regression with a cleanup command.

## October 4 eleven-target checkpoint

The [2026-10-04 refresh](M1-release-fuzz-evidence-2026-10-04.md) passes all eleven
current targets sequentially at maintainer-merged Core
`092dba2335546c77ce75a62ce6f4d1b39938e369` and Conformance
`8cc2213896d5d96a7db543d47d3634712491eae9`: 368,727,058 executions, each with
605 or 606 observed mutation seconds. All targets use four workers and empty
isolated generated-corpus caches. Independent checks verify full source/Git blob,
Go archive/distribution, declared inventory, duration/PASS/exit, sequential order,
private log and generated-corpus provenance; post-run module verification passes.
The run requests `-fuzztime=10m5s` with an unchanged minimum 600 mutation seconds
and 15-minute inner/outer deadlines. Maintainer evidence review and intentional
final release-candidate selection/refresh remain separate.

## Acceptance limits

The added ARN/XML targets and strengthened marker target close inventory gaps.
All nine then-declared targets passed the [recorded extended checkpoint run](M1-release-fuzz-evidence-2026-10-03.md)
on 2026-10-03. That immutable historical evidence does not cover the later
FuzzQueryErrorEnvelope target or its source revision. The new target separately
passed a [recorded ten-minute checkpoint](M1-query-error-fuzz-evidence-2026-10-04.md)
on 2026-10-04, with fresh-cache source/toolchain/corpus verification. These dated
records remain separate. The later success-envelope target independently passed
its [ten-minute checkpoint](M1-query-success-fuzz-evidence-2026-10-04.md); those three historical runs do not constitute one
eleven-target candidate run. The current checkpoint above supplies that full
inventory at its separately recorded exact merged pair. The three historical
checkpoints are maintainer-reviewed; the current eleven-target evidence awaits
maintainer review. Final release acceptance stays open.
Refresh all eleven targets against the final reviewed candidates, alongside final native
SDK/operator, CLI/reference, traceability and performance evidence. M1 and C1/C2
release claims remain open until their separate gates are satisfied.

## October 7 selected merged-candidate checkpoint

The [October 7 refresh](M1-release-fuzz-evidence-2026-10-07.md) passes all eleven
targets on clean merged Core `34a0f0635980f5dd1a2b07cf21cf7cf5d189d3fc` and
Conformance `99928f8f71bde59e7744e185c79c2aaf50bed035`: 321,010,512 executions
and 6,659 observed mutation seconds. Source/Git blobs, complete toolchain,
module caches, private log and generated-corpus provenance independently verify.
The separate native timeout and concurrent CLI overall deadline remain failed
attempts; their [investigation](local-native-budgets-2026-10-07.md) and native
runner correction do not change this exact-source fuzz record. Maintainer review
and complete release acceptance remain separate. No broad rerun is needed for
evidence documentation alone; refresh deliberately when qualifying changed code.

## Patched Go 1.27.2 local qualification — 2026-10-09

[The selected merged pair](M1-release-fuzz-evidence-2026-10-09.md) passes all eleven
targets with at least 600 actual mutation seconds each and complete independent
source/toolchain/log/corpus verification. Historical Go 1.27.1 records retain
their own inputs. Evidence review, personal testing and complete M1/C1/C2
release acceptance remain separate.
