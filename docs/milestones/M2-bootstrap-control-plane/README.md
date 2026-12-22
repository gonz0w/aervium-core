# M2 first slice — durable identity and bootstrap

Status: Approved, 2026-10-10. Owner: @gonz0w.

Approved by maintainer merge of [Core PR #72](https://github.com/gonz0w/aervium-core/pull/72), 2026-10-10, revision `403b93d408699615ad6d2064ff3969324b7b2a6f`.

Only durable identity and bootstrap are active. The developer server still
uses in-memory state. The durable runtime stays disabled until native
verification is complete. [Issue #105](https://github.com/gonz0w/aervium-core/issues/105)
tracks the remaining work.

| Read about | Start with |
| --- | --- |
| Scope and requirements | [Product requirements](PRD.md) · [Design](EDD.md) · [Test cases](TDD.md) |
| Setup and state | [Operator contract](operator-contract-v1.md) · [Offline schema check](schema-install-source-v1.md#check-the-installer-offline) · [Restart](durable-restart-composition-v1.md) |
| Requests and recovery | [IAM and STS](durable-iam-source-v1.md) · [Audit export](audit-export-source-v1.md) · [Proposed backup and recovery](backup-manifest-v1.md) |

## Design and implementation history

The sequence below records individual decisions and the evidence available
at each step. See the [evidence guide](../../testing/README.md) for later
checks and their limits.

Dependency admission is
accepted; key-file/envelope v1 byte formats are admitted through
[Core #79](https://github.com/gonz0w/aervium-core/pull/79), merge
`23d1aad9b3fb7a0db6514d356aac0156846022ac`. Other persistent formats and
ownership/reservation integration still require admission. The
[initial configuration/target contract](config-target-contract-v1.md) is admitted through
[Core #85](https://github.com/gonz0w/aervium-core/pull/85), merge
`ae1b3897ac85495a080d229c62f785640d1751bc`. Its
[portable parser/target component](../../testing/M2-config-components.md) remains
isolated from an operator interface. The
[read-only config custody component](../../testing/M2-control-custody-components.md)
adds native file-profile checks; process identity/group and lifetime guards remain open.
The [local identity/group refinement](local-identity-contract-v1.md) is admitted
through [Core #91](https://github.com/gonz0w/aervium-core/pull/91), merge
`6b4bfe23ca89a79a1377cf1c8d670a982a3fe8c0`. Its
[portable components](../../testing/M2-local-identity-components.md) add isolated
inventory/policy/supplied-observation comparisons.
[Native kernel capture](../../testing/M2-kernel-credential-components.md) adds isolated
process observations. [Retained source custody](../../testing/M2-registry-custody-components.md)
adds isolated descriptor lifetimes. The [private bounded helper executor](../../testing/M2-helper-executor-components.md)
adds synthetic process/cleanup evidence. [Installed helper qualification](../../testing/M2-installed-helper-qualification.md)
adds actual non-root libc comparison evidence; full live identity admission remains open. The broader M2
roadmap and release claims retain their separate gates.

- [PRD: operator outcomes and scope](PRD.md)
- [EDD: runtime, state and recovery contracts](EDD.md)
- [Provisioning/operator v1 amendment](operator-contract-v1.md)
- [Operator protocol acceptance plan](operator-test-design-v1.md)
- [Approved fixed offline installer binding](installer-binding-v1.md)
- [Portable operator byte/model coverage and remaining native gates](../../testing/M2-operator-protocol.md)
- [TDD: requirement traceability and acceptance gates](TDD.md)
- [Proposed backup manifest and recovery cases](backup-manifest-v1.md)
- [Run the offline recovery checks](backup-manifest-v1.md#rehearse-recovery-decisions-offline) with `make recovery-check`
- [Synthetic backup manifest example](backup-manifest-vectors-v1.json)
- [Admitted key-file and envelope v1 specification](key-envelope-format-v1.md)
- [Checked synthetic format vectors](key-envelope-vectors-v1.json)
- [Admitted typed secret payload v1](secret-payload-format-v1.md)
- [Synthetic payload proposal vectors](secret-payload-vectors-v1.json)
- [Isolated byte components and remaining acceptance](../../testing/M2-secret-format-components.md)
- [Read-only native key-file component](../../testing/M2-key-custody-components.md)
- [Read-only native configuration custody](../../testing/M2-control-custody-components.md)
- [Admitted configuration and target ownership v1](config-target-contract-v1.md)
- [Admitted local identity and group v1 refinement](local-identity-contract-v1.md)
- [Admitted private live identity lifetime owner refinement](live-identity-owner-v1.md)
- [Isolated portable local identity components](../../testing/M2-local-identity-components.md)
- [Isolated native kernel credential capture](../../testing/M2-kernel-credential-components.md)
- [Retained registry/helper source custody](../../testing/M2-registry-custody-components.md)
- [Isolated bounded helper executor](../../testing/M2-helper-executor-components.md)
- [Installed FreeBSD helper qualification](../../testing/M2-installed-helper-qualification.md)
- [Canonical synthetic config example](config-target-v1.example.json)
- [Research and pinned source evidence](../../program/M2-durable-identity-research.md)
- [Accepted entry decision](../../adr/0002-m2-limited-entry.md)
- [Accepted storage/commit decision](../../adr/0003-m2-durable-identity-transactions.md)
- [Accepted key custody decision](../../adr/0004-m2-local-key-custody.md)

## Approved decision

The maintainer approved a single-account, loopback-only durable lab runtime with
PostgreSQL, a reviewed pgx driver and **unattended restart using an owner-restricted
local key file**. Preserve the ephemeral `aervium-dev` command and its reset
contract. The commit/audit, restore/revocation and bounded implementation sequence
are approved together. Source/native dependencies are accepted through
[Core #74](https://github.com/gonz0w/aervium-core/pull/74) and
[Core #77](https://github.com/gonz0w/aervium-core/pull/77). Key-file/envelope v1
encoding, configuration and typed payload admission are recorded above; schema,
backup and certificate/time/reservation formats need their remaining admission
reviews before use.

The maintainer accepted [M1 development](https://github.com/gonz0w/aervium-core/issues/1)
and moved extensive testing to beta. [M1 release review](https://github.com/gonz0w/aervium-core/issues/120)
retains detailed personal, native and client testing. The accepted fuzz evidence
applies to its frozen revisions. AWS work and dedicated AMD64 measurements
remain deferred. The entry ADR keeps this M2 implementation bounded.

## Admission and implementation order

1. Design and limited entry approval are recorded above. This is the active
   package; old program links point here. CI alone does not approve a design.
2. Source and [native dependency admission](dependency-native-admission-2026-10-10.md)
   are accepted, including ICU bundled-notice review. PostgreSQL 18.6/pgx v5.11.0
   interoperability, exact packages and the final lab audit have dated evidence;
   host/CI Python tooling remains a separate review.
3. The [exact key-file/envelope format](key-envelope-format-v1.md) is admitted.
   Implement/test the isolated byte and native custody components; the
   [byte implementation](../../testing/M2-secret-format-components.md) has separate
   regression coverage and open integration gates. The isolated native reader is
   accepted through [Core #83](https://github.com/gonz0w/aervium-core/pull/83), merge
   `6a6234b4ece5fea5cad99d1967bbb77bf9a4fd44`; its receipt does not admit custody
   lifecycle/startup. The admitted configuration has portable parser and lexical
   separation coverage; the isolated read-only config custody component adds
   file-profile checks. The local identity/group lookup profile is admitted;
   isolated portable comparisons have regression coverage. Implement/qualify
   native installed process/group identity and helper qualification/integration,
   target identities and lifetime ownership guards next. Review initial DDL, typed secret
   payloads and remaining operator/profile contracts before offline provisioning;
   authenticated backup formats precede backup/restore use. No durable listener starts implicitly.
4. Add transactions and durable audit admission, then reuse the existing public
   IAM/STS adapters with durable backend conformance and concurrency tests.
5. Add restart, backup/restore, key rotation and migration operator workflows.
6. Run one exact-candidate local/native/client qualification checkpoint and
   publish achieved C0 evidence. Do not convert historical M1 evidence into
   qualification of the new runtime.

Each step is a signed PR left open for @gonz0w. Exact formats and their ownership/
reservation integration must be admitted before corresponding product writes.
No NATS, OpenBao, jobs, agents,
Admin HTTP API, public exposure or additional AWS service is approved here.

## Review blockers and boundaries

The [private identity owner refinement](live-identity-owner-v1.md), reviewed under
[Core #157](https://github.com/gonz0w/aervium-core/issues/157), was admitted through
[Core PR #158](https://github.com/gonz0w/aervium-core/pull/158), merge
`4b704fd4280a39613b04d01288544e796f195a6e`. It locates the future private executor
beside native source custody and retains pure lookup comparisons in
`localidentity`. The [observation-plan boundary](../../testing/M2-local-identity-components.md#observation-plan-boundary-follow-up)
implements those pure methods under #159. The [private executor relocation](../../testing/M2-custody-helper-relocation.md),
tracked under #161, supplies separate component evidence in `keycustody`; native
lifetime admission remains open. The first isolated owner supplies no live config/key/action
authority; #107 and target/lock/database integration remain separate.

The implementation's exact schema/envelope/config version manifest must be
reviewed before first use; the EDD defines the
logical contract and prevents unreviewed formats being written. Approved lab
resource/recovery bounds still need measurement. M1 personal
testing and the two deferred environments remain separate manual/acceptance
items. No AWS setup or new performance machine is requested for this design PR.

The [typed payload v1 design](secret-payload-format-v1.md) is admitted through
[Core #152](https://github.com/gonz0w/aervium-core/pull/152), merge
`4498e0097323146127dda657b8a7c551fa707114`. It refines the five
already-approved secret purposes under [Core #151](https://github.com/gonz0w/aervium-core/issues/151),
a bounded slice of [schema/payload gate #110](https://github.com/gonz0w/aervium-core/issues/110).
It admits isolated plaintext codecs only; its standalone synthetic vectors do not
admit DDL, reservation integration, certificate lifecycle or product writes.
The [read-only typed reader](../../testing/M2-typed-payload-reader.md) adds
authenticated decoding and purpose-specific output under Core #153. The
[isolated encoders](../../testing/M2-typed-payload-encoder.md) add canonical input
conversion and detached frames under Core #155. Certificate/row/time admission,
durable reservations and full runtime qualification remain open.

The [source admission record](dependency-admission-2026-10-10.md) and
[accepted native deployment](dependency-native-admission-2026-10-10.md) retain
their separate locks and observations. The native receipt records 15 distinct
focused checks, 29 observations, removal/reinstall and verified VM teardown.
The [Python development-tool advisory follow-up](https://github.com/gonz0w/aervium-core/issues/76)
tracks the separate host/CI interpreter disposition.

The [durable reservation v1 contract](reservation-contract-v1.md) was admitted by
[Core PR #200](https://github.com/gonz0w/aervium-core/pull/200), merge
`7f1f12826468cbb4a99cda89b187268e043e31ec`, under
[Core #199](https://github.com/gonz0w/aervium-core/issues/199),
a bounded slice of schema gate #110. Its [fault matrix](reservation-test-design-v1.md)
is planned. It proposes only counter/context/transaction/one-use semantics; full
DDL/role grants, time formats and native product writes remain unadmitted.

The [UTC time/watermark v1 contract](time-state-contract-v1.md) and
[ADR-0005](../../adr/0005-m2-durable-time-admission.md) were admitted by
[Core PR #202](https://github.com/gonz0w/aervium-core/pull/202), merge
`696ce2dd2d666b1b1502e99b86f142387a6d063a`; the
[Test Design](time-state-test-design-v1.md) remains planned under
[Core #201](https://github.com/gonz0w/aervium-core/issues/201), a bounded slice of
schema gate #110. Full physical schema/grants, certificate/operator contracts and
native/public/runtime acceptance remain separate.

The [isolated UTC metadata/arithmetic component](../../testing/M2-time-format-components.md)
under [Core #203](https://github.com/gonz0w/aervium-core/issues/203) provides portable
T01/T02 subsets. No live clock, watermark transaction, SQL, session/TLS or native
runtime admission follows from its immutable detached values.

The [bookkeeping schema v1 candidate](bookkeeping-schema-v1.md) supplies proposed
physical context, lifetime-history, attempt and watermark relations plus narrow
functions/permissions under Core #205. Its [B01–B14 Test Design](bookkeeping-schema-test-design-v1.md)
is unexecuted. Complete identity/audit/schema manifest, operator privileges and
native/runtime admission remain open under #110/#112; this is no installed DDL.

The bookkeeping subset was admitted through [Core PR #206](https://github.com/gonz0w/aervium-core/pull/206),
merge `6d71e2154686b67ac24094b89908a29b36ab89e0`; B01–B14 remain planned.
The [identity-state schema candidate](identity-state-schema-v1.md) and
[planned I01–I16 matrix](identity-state-schema-test-design-v1.md), under Core #207,
propose durable IAM/STS lifetime/state bindings. Full audit/export, certificate/
cursor and schema/privilege manifest admission remain open; no SQL is installed.

The identity-state subset was admitted through [Core PR #208](https://github.com/gonz0w/aervium-core/pull/208),
merge `d40ec9fd091c1177a99cf12eb1d685fb496a9229`; I01–I16 remain planned.
The [audit/export candidate](audit-export-schema-v1.md),
[synthetic canonical record vectors](audit-record-vectors-v1.json) and
[planned A01–A16 matrix](audit-export-schema-test-design-v1.md) refine #209 under #110.
Full CA/leaf/cursor, role/creator/version manifest, operator and native/public
runtime admission remain open. The canonical login role is `aervium_runtime`,
matching the admitted configuration; earlier bookkeeping spelling is corrected.

The audit/export subset was admitted through [Core PR #210](https://github.com/gonz0w/aervium-core/pull/210),
merge `5cc8dffc4c1157a04f591bda6c764b022b67dda0`; A01–A16 remain planned.
The [endpoint trust/cursor schema candidate](endpoint-trust-schema-v1.md) and
[planned E01–E18 matrix](endpoint-trust-schema-test-design-v1.md), under Core #211,
propose immutable CA/leaf/HMAC bindings, bounded endpoint history and certificate
lifetimes. Complete creator/catalog/role/version manifest, operator/renewal and
native/private/public/resource acceptance remain open.

The endpoint subset was admitted through [Core PR #212](https://github.com/gonz0w/aervium-core/pull/212),
merge `19263df19bf41104d2145fd8ada4e58496457be0`; E01–E18 remain planned.
The [initial schema/creator/role/version manifest candidate](schema-manifest-v1.md),
[source inventory](schema-source-inventory-v1.json) and
[planned M01–M16 matrix](schema-manifest-test-design-v1.md), under Core #213,
consolidate exact privileges and fail-closed admission. Run
[`make schema-check`](schema-install-source-v1.md#check-the-installer-offline)
to compare the installer SQL with the reviewed declarations and fixture.

The manifest was admitted in [Core PR #214](https://github.com/gonz0w/aervium-core/pull/214),
merge `f2dfcd644e934d54893600bc641cd59d75ded05d`. Under Core #215, the
[concrete SQL/permission fixture](schema-native-fixture-v1/README.md) adds
[bounded native evidence](../../testing/M2-schema-native-fixture.md); full runtime
catalog baseline/operator/startup and M01–M16 acceptance stay open.

The [symbolic catalog-projection proposal](catalog-projection-contract-v1.md),
tracked by [Core #217](https://github.com/gonz0w/aervium-core/issues/217) under #110,
defines generated-object identities, exact semantic/ACL comparison, actual-role
visibility and baseline-derived bounds. Its [C01–C14 Test Design](catalog-projection-test-design-v1.md)
is planned. This bounded design precedes complete baseline collection and private
startup integration; it changes no qualified fixture or source inventory.

The projection contract was admitted through [Core PR #218](https://github.com/gonz0w/aervium-core/pull/218),
merge `58ad7ecde7982be6ddf74efcc205b8405b8b54ac`. The
[isolated canonical byte component](../../testing/M2-catalog-byte-components.md),
tracked under Core #219, provides C03/C12 grammar/structural-budget subsets only;
native collection/semantic comparison/baseline and startup gates remain separate.

The byte component merged in [Core PR #220](https://github.com/gonz0w/aervium-core/pull/220)
at `91b6953ed33c6fa51fc16831c2ce2fc9982c39e2`. The proposed
[protected-role collection slice](catalog-role-slice-v1.md), tracked by
[Core #221](https://github.com/gonz0w/aervium-core/issues/221) under #110, fixes
role attribute mapping, forbidden memberships and setting-row discovery before
executable collection. Its [focused Test Design](catalog-role-slice-test-design-v1.md)
remains planned; no complete family/native profile or startup gate is qualified.

The role-slice design was admitted in [Core PR #222](https://github.com/gonz0w/aervium-core/pull/222)
at `8b15524896e6da549574e1128ec42554dcc17bcf`. Its
[isolated query component](../../testing/M2-catalog-role-components.md), under
[Core #223](https://github.com/gonz0w/aervium-core/issues/223), adds synthetic
strict field/set/denial, shared-context and synchronous cleanup evidence. Actual
backend/transport/peer/default/resource and complete catalog/startup gates stay open.

The [admitted disposable role backend](catalog-role-backend-v1.md) and
[planned BK01–BK10](catalog-role-backend-test-design-v1.md), tracked under
[Core #225](https://github.com/gonz0w/aervium-core/issues/225), define the missing
explicit configuration, shared snapshot/deadline, pre-decode and confirmed cleanup
boundary after merged Core PR #224. [Source/bound review](../../testing/M2-catalog-role-backend-review.md)
changes no implementation, native baseline or product authority. Native execution
requires separate builder/dependency upkeep and later qualification.

The [isolated role wire/transport guards](../../testing/M2-catalog-role-wire-guards.md),
under [Core #227](https://github.com/gonz0w/aervium-core/issues/227), implement
bounded fixed response framing, metadata/scalar checks and socket lifetime caps
under the backend design admitted by PR #226. Synthetic faults/race/fuzz results
retain their scope; worker/driver/controller/native and full startup gates stay open.

The [isolated private worker adapter](../../testing/M2-catalog-role-worker-adapter.md),
under [Core #229](https://github.com/gonz0w/aervium-core/issues/229), composes the
existing role collector with bounded private messages and terminal owned-stream
semantics. Synthetic owner confirmation supplies no actual process/server/observer
proof; pgx worker/controller/native and full catalog/startup acceptance remain open.

The [isolated protected-role pgx worker](../../testing/M2-catalog-role-pgx-worker.md),
under [Core #231](https://github.com/gonz0w/aervium-core/issues/231), composes the
admitted driver, wire guards, exact snapshot/probes and bounded messages through
synthetic live adapter/collector exchanges. Its isolated effective graph/licenses
and scans are reconciled; actual controller/observer/native and full catalog/
startup acceptance remain open. Native entry still requires builder upkeep/#76.

The [protected-role process-owner proposal](catalog-role-process-owner-v1.md) and
[planned PO01–PO12](catalog-role-process-owner-test-design-v1.md), under
[Core #233](https://github.com/gonz0w/aervium-core/issues/233), specify the next
fixed launch/Wait/pipe/custody/controller boundary before implementation. Their
[source review](../../testing/M2-catalog-role-process-owner-review.md) adds no
process/native/observer result or runtime/startup authority.

The [private client supervision component](../../testing/M2-catalog-role-client-supervisor.md),
under [Core #235](https://github.com/gonz0w/aervium-core/issues/235), supplies real
host-child/file-pipe/Wait/cancellation/held-root subsets after PR #234 design
admission. Frame-arrival delivery, full native Owner/controller/observer and
catalog/startup acceptance remain open.

The [frame-arrival component](../../testing/M2-catalog-role-frame-arrival.md),
Core #237/#110, validates canonical observed output before accepted staging.
Native source/peer/fixture/server/observer and runtime gates remain open.

The admitted [combined fixture-control boundary](catalog-role-fixture-control-v1.md)
and [FC01–FC14](catalog-role-fixture-control-test-design-v1.md), Core #239/#110, bind
controller/Owner messages, original deadlines, one-shot observer and independent
fixture teardown together. [Source review](../../testing/M2-catalog-role-fixture-control-review.md)
is historical design evidence only; subsequent admission and host implementation are linked below.

The combined fixture-control design was admitted through [Core PR #240](https://github.com/gonz0w/aervium-core/pull/240),
merge `f099fb17fc8593c31f31e52a6e381c5e0ab5d7cb`.
[Host fixture and isolated observer driver evidence](../../testing/M2-catalog-role-fixture-integration.md)
is tracked by [Core #241](https://github.com/gonz0w/aervium-core/issues/241) under #110.
The batch composes both peers, bounded permits, real process joins and independent
teardown with synthetic source/kernel/server/VM authority. No new installed native
executable or native baseline is admitted; complete native/resource/runtime and
release gates remain open. GitHub owns live status, priority and dependencies.

The [root launch observation and replacement](../../testing/M2-native-packet-root-admission.md),
Core #270/#271, retains a failed strict root credential entry after passing
UID/environment/Dir/kernel guards. Explicit pre-harness process credential selection
keeps the strict profile and all six unrun cases; exact replacement review precedes
any fresh experiment. Installed/catalog/runtime gates remain open.

The [six-case packet observation and record-semantics replacement](../../testing/M2-native-packet-record-semantics.md),
Core #273/#274, records passing entry and four quiet subtests but failed initial
short-read/empty predicates. Aggregate and installed/catalog/runtime gates remain
open. Revised bounded probes do not change production endpoint acceptance and
require a new exact source/build/pin review before execution.

The [October 16 failed preparation observation](../../testing/M2-native-packet-preparation-observation-2026-10-16.md),
Core #276, retains the reviewed #275 candidate and an SSH banner timeout before
mutation or binary execution. All six replacement cases remain NOT_RUN; independent
teardown/input checks pass. Full native/catalog/runtime gates remain open.

The [packet cleanup-scope observation/replacement](../../testing/M2-native-packet-cleanup-scope.md),
Core #278/#279, records fresh clean p5 preparation and complete case bodies,
with two deferred registry failures. Exact unexecuted replacement review keeps
pair-owned and final global cleanup checks; broader native/runtime gates stay open.

The [October 16 native root packet qualification](../../testing/M2-native-packet-qualification-2026-10-16.md),
Core #281, passes all six exact #280 candidate cases after fresh clean p5
preparation and independent complete outer cleanup/input checks. Installed tools,
entry/FD3/cross-process and full catalog/runtime/release gates remain open.

The [bounded restart source continuation](durable-restart-composition-v1.md) connects worker transactions with locked complete state/audit/endpoint hydration, preserving all native and activation gates. Its finite ownership does not implement a steady service.

The [finite atomic first-account source continuation](fresh-provision-source-v1.md) connects staged bootstrap/endpoint/audit creation to the original fixed worker. Parent key/profile publication, sustained service and complete qualification remain open.
