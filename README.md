# Aervium

Aervium combines an AWS-compatible control plane and BSD infrastructure
orchestration with an API-only Console and independent Conformance suite.

| Component | Source and guide | Go module |
| --- | --- | --- |
| Core | [Root source and design](docs/README.md) | `github.com/gonz0w/aervium-core` |
| Console | [console/](console/README.md) | `github.com/gonz0w/aervium-console` |
| Conformance | [conformance/](conformance/README.md) | `github.com/gonz0w/aervium-conformance` |

Start with [contributing](CONTRIBUTING.md), [local verification](docs/engineering/local-ci.md)
and the [source layout decision](docs/program/REPOSITORY_STRATEGY.md).
From root, `make monorepo-source` checks all components with already prepared
pinned tools; `make monorepo-full` also runs execution-gated product/fixture work.
Install one hook with root `make hooks`. Nested GitHub metadata is
[retained inert source](.github/README.md). This layout establishes no completed
cutover, deployed beta or new native/browser/reference/performance/release claim.

## Core scope and existing evidence

Live work: [shared private Project](https://github.com/users/gonz0w/projects/4),
[stable roadmap index](docs/milestones/github-roadmap-index.md) and
[GitHub workflow](docs/engineering/github-workflow.md).

Formerly BSD Cloud. The [rename guide](docs/engineering/aervium-rename.md) covers
repository/module names, developer commands and the CI transition.

AWS API-compatible cloud control plane and BSD-native infrastructure orchestration.

The M2 durable identity/bootstrap isolated components follow the
[approved first-slice design](docs/milestones/M2-bootstrap-control-plane/README.md).
The [native dependency admission](docs/milestones/M2-bootstrap-control-plane/dependency-native-admission-2026-10-10.md)
is accepted. The [key-file/envelope v1 formats](docs/milestones/M2-bootstrap-control-plane/key-envelope-format-v1.md)
are admitted through [Core #79](https://github.com/gonz0w/aervium-core/pull/79).
The [isolated byte components](docs/testing/M2-secret-format-components.md) have
regression/vector coverage. The [read-only native key-file component](docs/testing/M2-key-custody-components.md)
has focused FreeBSD filesystem evidence; custody lifecycle and durable integration remain open;
the [admitted configuration contract](docs/milestones/M2-bootstrap-control-plane/config-target-contract-v1.md)
has [isolated byte/lexical coverage](docs/testing/M2-config-components.md). Native
[configuration custody](docs/testing/M2-control-custody-components.md) adds isolated
read-only native checks. Process/group identity and lifetime ownership, schema,
CLI delivery and backup gates remain open.
The [local identity/group lookup contract](docs/milestones/M2-bootstrap-control-plane/local-identity-contract-v1.md)
is admitted through [Core #91](https://github.com/gonz0w/aervium-core/pull/91).
[Portable inventory/policy/observation components](docs/testing/M2-local-identity-components.md)
have isolated coverage. [Native kernel capture](docs/testing/M2-kernel-credential-components.md)
adds detached process observations. [Retained registry/helper source custody](docs/testing/M2-registry-custody-components.md)
adds isolated descriptor lifetimes. The [private bounded helper executor](docs/testing/M2-helper-executor-components.md)
adds synthetic process/cleanup evidence. [Installed helper qualification](docs/testing/M2-installed-helper-qualification.md)
adds dated non-root libc lookup evidence; complete lifetime admission remains open.
The [isolated private native owner](docs/testing/M2-private-native-identity-owner.md)
composes kernel/source/installed-helper custody and shutdown-resource retention;
complete native fault qualification and held config/key/runtime integration remain open.
The [private held config/key composition](docs/testing/M2-held-control-composition.md)
adds source integration of the original identity lifetime with retained control
descriptors and writer-only key custody. Its native acceptance remains open;
no durable command or product runtime is enabled.
The [configured-target/environment-lock source prefix](docs/testing/M2-storage-admission-prefix.md)
retains eight directory anchors and the original nonblocking environment lock,
stopping before database/key admission; native storage and durable workflow gates
remain open.
The [fixed same-identity database-worker source](docs/testing/M2-database-worker-source.md)
connects the writer custody prefix to a private verified-connection/session-guard
worker; full installer authority, native qualification and durable commands remain
open.
The [native cancellation matrix](docs/testing/M2-native-owner-cancellation.md)
adds both-role cancellation at every admission/retained guard with confirmed
helper, descriptor and hook cleanup; other native fault/concurrency gates stay open.
The [source-edge matrix](docs/testing/M2-native-owner-source-edges.md) adds actual
path/inode replacement rejection at every admission/retained guard for all five
held sources, with cleanup and terminal rejection after original-path restoration.
The [source metadata matrix](docs/testing/M2-native-owner-source-metadata.md) adds
in-place UID/GID/mode rejection at all source/admission/retained barriers, with
unchanged source inodes/bytes and terminal rejection after metadata restoration.
The [source content matrix](docs/testing/M2-native-owner-source-content.md) adds
same-inode/same-size final-byte faults at those barriers, preserving UID/GID/mode
and proving cleanup and terminal rejection after original-byte restoration.
The [ancestor metadata matrix](docs/testing/M2-native-owner-ancestor-metadata.md)
adds UID/GID/mode rejection on all four held directories at those barriers,
with unchanged leaf inodes/bytes and terminal rejection after restoration.
The [native credential matrix](docs/testing/M2-native-owner-credentials.md) adds
both-role initial UID/GID/group/root/taint rejection before the first helper,
with actual capture, positive installed queries and confirmed source cleanup.
The [zero-exit observation matrix](docs/testing/M2-native-owner-observations.md)
adds both-role stale/truncated synthetic output rejection at all eighteen slots,
with confirmed installed baseline lookups and native owner cleanup.
The [helper execution-failure matrix](docs/testing/M2-native-owner-execution.md)
adds both-role failed-start, exit, signal, stderr and output-cap rejection at all
eighteen slots, with actual installed prefixes and confirmed terminal cleanup.
The [Wait/pipe uncertainty matrix](docs/testing/M2-native-owner-wait-pipes.md)
adds both-role missing Wait state and inherited-pipe shutdown at all eighteen
slots, with source retention through discarded-owner GC until worker exit.
The [active-child cancellation/deadline matrix](docs/testing/M2-native-owner-active-child.md)
adds both-role running-child rejection at every query slot, confirmed kill/reap
before one source release, terminal copies and readiness/hook cleanup.
The [typed secret reader](docs/testing/M2-typed-payload-reader.md) adds isolated
authenticated signing/TLS/pagination decoding under the admitted payload v1
design. The [isolated encoders](docs/testing/M2-typed-payload-encoder.md) add
canonical input conversion and detached frames; schema/certificate/reservation
integration remains open.
The [isolated UTC metadata component](docs/testing/M2-time-format-components.md)
adds admitted pair conversion, ordering and checked arithmetic; live-clock,
database watermark and session/TLS integration remain open.

The [bookkeeping physical schema candidate](docs/milestones/M2-bootstrap-control-plane/bookkeeping-schema-v1.md)
proposes exact context/history/counter/watermark DDL and narrow permissions;
its native matrix is planned and complete schema/runtime acceptance remains open.


The [durable IAM/STS state candidate](docs/milestones/M2-bootstrap-control-plane/identity-state-schema-v1.md)
proposes immutable lifetime history and principal/policy/trust/credential/session
relations. Its native/public matrix is planned; full schema/runtime gates remain open.


The [durable audit/export candidate](docs/milestones/M2-bootstrap-control-plane/audit-export-schema-v1.md)
defines canonical redacted records, exact backlog accounting and bounded file-copy
checkpoint ordering. Synthetic byte vectors support proposal review; its native/public
matrix remains planned and no durable exporter is implemented.

The [endpoint trust/cursor candidate](docs/milestones/M2-bootstrap-control-plane/endpoint-trust-schema-v1.md)
proposes durable CA/leaf/HMAC storage, loopback certificate lifetime and restart/
restore bindings. Its native/public matrix and full manifest/operator/runtime
acceptance remain open.


The [initial schema/role/version manifest candidate](docs/milestones/M2-bootstrap-control-plane/schema-manifest-v1.md)
and [source inventory](docs/milestones/M2-bootstrap-control-plane/schema-source-inventory-v1.json)
consolidate the admitted subsets; exact compiled SQL/native catalog and runtime
acceptance remain open.


The [concrete native schema fixture](docs/milestones/M2-bootstrap-control-plane/schema-native-fixture-v1/README.md)
has [172 focused native SQL/privilege observations](docs/testing/M2-schema-native-fixture.md).
Full installed catalog baseline, operator/startup and runtime qualification remain open.

The [catalog-projection proposal](docs/milestones/M2-bootstrap-control-plane/catalog-projection-contract-v1.md)
and [focused Test Design](docs/milestones/M2-bootstrap-control-plane/catalog-projection-test-design-v1.md)
define the next reviewed symbolic comparison/collection boundary. Two-install
baseline and drift evidence remain planned; no startup admission is implemented.

The [selected catalog extraction source](docs/testing/M2-catalog-scope-source.md)
collects schema/database scope, both bookkeeping functions and all18 tables with
156 columns through one bounded qualification session. Remaining catalog families,
worker integration, native baseline and installed startup continuity are unfinished.

The [complete catalog/installed source continuation](docs/testing/M2-catalog-installed-source.md)
connects all ten families, fixed response profiles and original-connection C13
ordering. Native expectations remain nil and activation false; real install/use/
restart and all held qualification/publication gates remain open.

The [isolated canonical catalog byte layer](docs/testing/M2-catalog-byte-components.md)
adds focused strict grammar, encoding/digest and structural-budget coverage.
Native collection, semantic validation and complete baseline admission remain open.

The proposed [protected-role collector slice](docs/milestones/M2-bootstrap-control-plane/catalog-role-slice-v1.md)
and [named fault Test Design](docs/milestones/M2-bootstrap-control-plane/catalog-role-slice-test-design-v1.md)
fix role/membership/settings scope and redacted query mapping before implementation.
Native qualification and the complete catalog/startup baseline remain separate.

The [isolated protected-role query component](docs/testing/M2-catalog-role-components.md)
adds fixed-query mapping, exact role/denial checks and confirmed-cleanup behavior
against synthetic sessions. Native backend/transport/default/visibility and full
catalog/startup qualification remain open.

The admitted [disposable protected-role backend](docs/milestones/M2-bootstrap-control-plane/catalog-role-backend-v1.md)
and [BK01–BK10 Test Design](docs/milestones/M2-bootstrap-control-plane/catalog-role-backend-test-design-v1.md)
refine explicit peer configuration, pre-decode limits, snapshot and process/server
cleanup before native implementation. Their [source/bound review](docs/testing/M2-catalog-role-backend-review.md)
adds no native result or product startup authority.

The [isolated protocol/transport guards](docs/testing/M2-catalog-role-wire-guards.md)
add pre-decode bounds and synthetic cancellation/close evidence under the admitted
backend design. Driver/worker/controller and native qualification remain open.

The [isolated private worker Session adapter](docs/testing/M2-catalog-role-worker-adapter.md)
composes bounded canonical messages with the role collector against independent
synthetic owners. Actual pgx worker/process/controller/server cleanup and native
qualification remain open.

The [isolated protected-role pgx worker](docs/testing/M2-catalog-role-pgx-worker.md)
adds synthetic real-driver setup/snapshot/probe and live adapter/collector evidence
with reconciled isolated dependencies. Actual controller/observer/native and full
catalog/startup acceptance remain open.

The [protected-role process-owner proposal](docs/milestones/M2-bootstrap-control-plane/catalog-role-process-owner-v1.md)
and [planned fault design](docs/milestones/M2-bootstrap-control-plane/catalog-role-process-owner-test-design-v1.md)
refine fixed launch, Wait/pipe joins and held controller custody before implementation.
Source review supplies no process/native/observer or startup qualification.

The [private client supervision component](docs/testing/M2-catalog-role-client-supervisor.md)
adds real host-child/file-pipe/Wait and held-cleanup evidence. Validated frame
arrival and full native Owner/controller/observer admission remain open.

M1 implements all 23 scoped IAM/STS operations; its acceptance and release gates
remain open. M2 durable workflow source is implemented locally; actual native
installation, persistence and restart acceptance remain open and activation refuses.

The [private catalog packet boundary](docs/testing/M2-catalog-native-packets.md)
adds bounded ancillary/credential/descriptor handling, original deadline and
joined cleanup coverage under the admitted fixture design. Its
[source-derived native profile](docs/milestones/M2-bootstrap-control-plane/catalog-native-packet-profile-v1.md)
remains separate from installed helper and measured native ABI/FD admission.
The [patched-compiler FD candidate](docs/testing/M2-fd-source-rebinding-2026-10-23.md)
retains its original unexecuted build evidence. The
[current-source successor](docs/testing/M2-fd-current-source-rebinding-2026-10-23.md)
rebinds the measurement to the connected source; native execution still requires
exact candidate publication and separate action-time approval.

The [admitted installed catalog custody/launch contract](docs/milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md)
combines independent manifest/target expectations, fixed host/FD/process bootstrap
and same-guest supervisor ownership before implementing the three tools.
Its [source/shape review](docs/testing/M2-catalog-installed-fixture-custody-review.md)
supplies no installed executable, kernel profile or native catalog admission.
The [private installed byte-binding batch](docs/testing/M2-catalog-installed-bindings.md)
groups all formats, cross-format comparisons and bounded streams with independent
fault tests. Decoded digests/PIDs/metadata and passing host byte tests supply no
native source/process/FD/VM authority or durable product implementation.
The [installed source lifetime/target seal](docs/testing/M2-catalog-installed-sources.md)
adds private fixed-source custody, root/public inventory checks and a concrete
FreeBSD filesystem/seal provider with portable faults and cross-build review.
No new installed tool or native filesystem/entry/launch result is claimed.

## Responsibilities

- AWS-compatible public API layer.
- IAM/STS and authorization.
- resource/common model.
- controllers/jobs.
- FreeBSD/OpenBSD agents.
- Admin API.
- service integrations.

## Design

See `docs/` and the program foundation package.

The [approved M1 design](docs/milestones/M1-compatibility-identity/README.md)
defines the full milestone. Steps 1–3 implement all 23 scoped IAM/STS operations,
including `AssumeRole`. Local operator health/counters and diagnostic redaction
checks are implemented. The [October 5 native evidence](docs/testing/M1-policy-pagination-native-evidence-2026-10-05.md)
records the earlier complete BSD checkpoint, including policy pagination.
Offline CLI/SDK workflows have separate reviewed evidence in Conformance #96.

The [October 9 patched local qualification](docs/testing/M1-patched-local-qualification-2026-10-09.md)
passes at merged Core `5a92996` / Conformance `d6755fb` with Go 1.27.2:
both native BSD suites, all 788 client/operator cases per OS, eleven extended
fuzz targets, offline CLI/SDK workflows and dated artifact review. Source,
binary, inventory, corpus and teardown verification pass. This selected C0
developer preview is ready for evidence review and personal testing.
Historical checkpoints and failed attempts retain their own exact sources.
AWS work remains deferred until local completion, personal testing and an
explicit decision to resume; native AMD64 measured performance is separately
deferred. M1 closure and released C1/C2 claims remain open.

## Development

The admitted [disposable catalog builder upkeep](docs/engineering/native-builder-upkeep-v1.md)
and [planned fault design](docs/engineering/native-builder-upkeep-test-design-v1.md)
define the next local M2 preparation boundary. Its
[source review](docs/testing/native-builder-source-review-2026-10-13.md) records
the pinned delegated helper and the hosted post-execution digest limitation.
Native preparation receipts and installed executable admission remain separate.

The separate [catalog builder preparation command](docs/testing/M2-catalog-builder-preparation.md)
implements the admitted upkeep boundary with bounded inventories, removal/audit
checks and independent process teardown. Its portable tests and native attempt
receipts remain distinct from catalog/runtime qualification.
One signed-candidate standalone preparation and wrong-archive entry probe have
dated evidence; seven failed/nonqualifying attempts retain their exact sources.
Installed catalog executable/ABI, full native fault and runtime gates remain open.

The [user-name boundary regressions](docs/testing/M1-user-name-boundaries.md)
distinguish CreateUser's 64-character limit from the 128-character limit on the
other ten scoped UserName inputs, preserving authorization and rejected state.

```sh
make tools go-tools hooks
make check lint test secrets
# Use the focused lane for eligible changes; go-quality is the full checkpoint.
make go-build
bin/aervium-dev
```

The process prints endpoint metadata and an owner-only temporary bundle path.
[Run the independent SDK probe](docs/testing/developer-identity-probe.md) using
that path. The [support matrix](docs/compatibility/M1-identity-probe.md) records
current evidence and limitations.

The [release fuzz inventory](docs/testing/release-fuzz.md) maps seventeen Core targets
and three Conformance targets to the approved test plan, including the merged
Query success-envelope validator in Conformance PR #31. The nine then-declared
targets passed [recorded ten-minute checkpoint runs](docs/testing/M1-release-fuzz-evidence-2026-10-03.md),
and the error-envelope target separately passed its
[recorded ten-minute checkpoint](docs/testing/M1-query-error-fuzz-evidence-2026-10-04.md).
Those historical records exclude the new success validator, which separately passed
its [ten-minute checkpoint](docs/testing/M1-query-success-fuzz-evidence-2026-10-04.md). The evidence
was maintainer-reviewed/merged in [Core PR #31](https://github.com/gonz0w/aervium-core/pull/31);
all eleven targets passed the [October 4 merged-checkpoint refresh](docs/testing/M1-release-fuzz-evidence-2026-10-04.md)
in one sequential run: 368,727,058 executions and at least 605 mutation seconds
per target. Source/toolchain/log/corpus verification passes. Intentional final
release-candidate acceptance remains open. The [October 7 merged-candidate refresh](docs/testing/M1-release-fuzz-evidence-2026-10-07.md)
passes all eleven targets with 321,010,512 executions and independently verified
source/toolchain/corpus provenance. Native and CLI refresh results remain
separate; failed deadlines do not qualify those lanes.

The [23-operation SDK inventory](https://github.com/gonz0w/aervium-conformance/blob/3623a79823a636b8d60457e961edc83bfc4d739d/docs/testing/M1-operation-traceability.md) maps each operation to
positive/negative cases, decoded field relationships and public effects. Merged
Conformance PR #30 strengthens SDK errors and policy/key paging. Merged PR #31
adds [complete success-envelope checks and selected defaults](https://github.com/gonz0w/aervium-conformance/blob/12c27720527272f83a5205c923cada967bf8ebac/docs/testing/query-success-contract.md),
preserving existing reports. Remaining input/default combinations, reference and
final candidate acceptance stay open; dedicated amd64 performance is deferred.

Maintainer-merged [Conformance PR #33](https://github.com/gonz0w/aervium-conformance/pull/33)
adds known first/next/final ListUsers pages, complete fields, cursor/filter bindings,
page-size limits, empty results and public restoration. Maintainer-merged
[Conformance PR #34](https://github.com/gonz0w/aervium-conformance/pull/34) extends the
[focused pagination contract](https://github.com/gonz0w/aervium-conformance/blob/edee41641e54082d2a93277ef316e5bcfec9dd76/docs/testing/user-pagination-contract.md)
with controlled deletion/insertion between pages: resume the original opaque
cursor, require the new distinct-ID user and surviving fields, omit the deleted
user and verify current state and public cleanup. All 180 existing cases pass
locally against reviewed Core `5223182002ffae5f0cd7c5b2069562c750cd7cca`, with unchanged
ordered names/schema and SDK pins. This covers one sequential developer scenario;
additional interleavings and AWS mutation equivalence remain open. Final
native/reference acceptance remains pending.

Maintainer-merged [Conformance PR #35](https://github.com/gonz0w/aervium-conformance/pull/35)
adds [rejected-mutation state checks](https://github.com/gonz0w/aervium-conformance/blob/3b60f82e45de5f6928f3180fb5f5cf3631e891f1/docs/testing/rejected-mutation-state.md)
to sixteen existing rejection cases. Immediate public reads require known
user/role fields, current key metadata/status and complete policy names/text to
survive. The passing path adds 32 bounded reads and no allocations or mutations.
All 180 SDK/operator/audit cases pass against reviewed Core
`a83f4b1c7cf8f358a104180371dcd2b34b26a2f6`, with unchanged ordered cases/schema and
SDK pins. Remaining rejected inputs, hidden allocations, concurrent atomicity,
reference and final acceptance remain separate.

Maintainer-merged [Conformance PR #36](https://github.com/gonz0w/aervium-conformance/pull/36)
extends the [rejection-state catalogue](https://github.com/gonz0w/aervium-conformance/blob/3623a79823a636b8d60457e961edc83bfc4d739d/docs/testing/rejected-mutation-state.md)
to all 22 currently declared direct IAM mutation-rejection cases in the primary
workflows. Invalid-name requests preserve a complete before/after account
inventory; repeated policy/entity deletion preserves absence, surviving fields,
keys and policy text. The six follow-up cases add 14 bounded reads, for 46 total,
without new mutations or resources. All 180 cases and complete local quality
checks pass against reviewed Core `a1bca1bda0e288b23f799af746c9950bd5564170`.
Final candidate acceptance remains pending; further input
combinations, STS allocations and concurrent atomicity remain separate.

Maintainer-merged [Conformance PR #37](https://github.com/gonz0w/aervium-conformance/pull/37)
adds [complete session result checks](https://github.com/gonz0w/aervium-conformance/blob/e20c91e702d130bb750b87eb5a7c8b37aca12050/docs/testing/session-result-contract.md)
to all eight successful primary AssumeRole calls. Credentials, known role/session
identity, configured-account ARN, requested/default lifetime and optional field
omissions are required. Repeated session names must produce distinct key IDs,
secrets and tokens. All 180 existing SDK/operator/audit cases and full local
quality pass against reviewed Core `b44e3d25957920fe781fcf20777f82e8a5a86694`,
with unchanged calls, resource allocations, ordered report cases/schema and pins.
Same-host expiration bounds allow whole-second serialization; remote clock skew,
reference equivalence and final candidate acceptance remain separate.

Maintainer-merged [Conformance PR #38](https://github.com/gonz0w/aervium-conformance/pull/38)
strengthens [thirteen lifecycle field cases](https://github.com/gonz0w/aervium-conformance/blob/48b0a6f4b4d3e9dc146317d314d66ec9660ff1cb/docs/testing/sdk-field-contract.md#lifecycle-reads-and-recreation).
Authorized User/Role reads preserve complete known fields; caller identity
remains exact after policy denial or source-key deactivation. User/key recreation
requires complete modeled creation fields alongside fresh user IDs and stable
ARNs. All six successful primary SDK GetCallerIdentity calls share configured
account and independent user/session expectations. All 180 cases and full local
quality pass against reviewed Core `a7d7c80ea5052b81003bf31c336679c79677fdf9`,
with unchanged requests, resources, ordered report cases/schema and pins.
Remaining inputs/defaults and final acceptance remain pending.

The [earlier 2026-10-04 native checkpoint](docs/testing/M1-native-evidence-2026-10-04.md)
executes the assertions then present at merged Core
`6103870188939e422aa22fe62979cbe3d27ab4dd` and Conformance
`97dfeec0b77b1fd773477b6aec9e44131c88497f` on patched FreeBSD 15.1 and OpenBSD 7.9.
Each OS passes 192 current Core tests, 157 earlier Core tests, 485 Conformance
tests and all 788 client/operator cases. Six explicit Conformance integration
skips comprise five separately executed operator suites and deferred performance.
FreeBSD current/earlier Core race tests pass; OpenBSD race is unsupported.
The aggregate summary records verified source, artifact, report and binary hashes.
This checkpoint does not close final-candidate or dedicated performance gates.

Maintainer-merged [Conformance PR #44](https://github.com/gonz0w/aervium-conformance/pull/44) adds
[complete ListRoles pagination checks](https://github.com/gonz0w/aervium-conformance/blob/fe72b6707aeadfccd2fd14119794ca93687c4e30/docs/testing/role-pagination-contract.md)
within the existing `first-role-page` case. Three known roles must traverse bounded
first/next/final pages with complete fields and distinct opaque cursors; omitted/
maximum page sizes, empty filters and altered/wrong-action/upper-size rejections
also pass. Fifteen bounded calls add one temporary role, with public cleanup and
exact two-role restoration even after lost creation or caller cancellation.
All 180 SDK/operator/audit cases pass locally against reviewed Core
`b999d6be1973948be01b115610456e7bc9a7d692`; ordered cases/schema and SDK pins remain
unchanged. Scripted SDK/race regressions and complete local quality pass.
The [native role pagination refresh](docs/testing/M1-role-pagination-native-evidence-2026-10-04.md)
now executes both role helpers at the exact merged pair; historical fuzz evidence
retains its older inputs, and final-candidate acceptance remains open. AWS reference
and dedicated amd64 performance stay deferred; CLI dependency/workflows and M1/C1/C2 gates remain open.

Maintainer-merged [Conformance PR #46](https://github.com/gonz0w/aervium-conformance/pull/46) extends
[role pagination](https://github.com/gonz0w/aervium-conformance/blob/a6719f1125551a64d9da7e4bde0ff96d1c886fa3/docs/testing/role-pagination-contract.md)
with a controlled unseen-role deletion/replacement. Resume the original opaque
cursor, require complete surviving/replacement fields and correct next/final
markers, then verify current state and public restoration to the two original
roles. The helper makes 24 bounded calls and creates two temporary roles
sequentially, with at most three live roles. All 180 SDK/operator/audit cases
pass against reviewed Core `0137468f4a56f9211c1483d718c1c1aa7547143b`; ordered
cases/schema and SDK pins remain unchanged. Scripted SDK/race regressions and
full local quality pass. This covers one sequential developer scenario, with
additional interleavings, AWS equivalence and final native/fuzz acceptance open.
AWS reference and dedicated amd64 performance stay deferred; CLI and M1/C1/C2
gates remain open.

Maintainer-merged [Conformance PR #49](https://github.com/gonz0w/aervium-conformance/pull/49) adds
[complete ListUserPolicies pagination checks](https://github.com/gonz0w/aervium-conformance/blob/fed17a2c9a9f5aab2c5a9d12124d16ef29b85893/docs/testing/user-policy-pagination-contract.md) within the existing first-policy-page case.
Three known policy names must traverse bounded first/next/final pages with exact
order and distinct opaque markers; omitted/maximum sizes, changed-user/altered/
wrong-action markers and size bounds are checked. Removing the temporary policy
then resuming the original second-page cursor must yield an empty final page.
The helper makes 23 bounded calls and adds one temporary duplicate of the read
policy, with public restoration of both original names/documents after failures
or cancellation. All 180 cases pass against reviewed Core
`859ae57974f01cc7b4da8a1fce8718ab32386c6c`; ordered cases/schema and SDK pins are
unchanged. Independent SDK/race regressions and full local quality pass.
The [policy pagination native refresh](docs/testing/M1-policy-pagination-native-evidence-2026-10-05.md)
executes both policy helpers at the exact merged pair; historical fuzz records
retain older inputs. Additional interleavings, reference and final-candidate
acceptance remain open; AWS reference
and dedicated amd64 performance stay deferred, with CLI/M1/C1/C2 gates open.

Maintainer-merged [Conformance PR #51](https://github.com/gonz0w/aervium-conformance/pull/51) adds
[complete ListRolePolicies pagination checks](https://github.com/gonz0w/aervium-conformance/blob/0000abe70510e0b3f72728d3c067b6871f7309ba/docs/testing/role-policy-pagination-contract.md) within the existing first-role-policy-page case.
Three exact ordered first/next/final pages, distinct opaque markers, omitted/
maximum sizes, changed-role/altered/wrong-action markers and size bounds are
checked. Removing the temporary policy and resuming the unchanged second-page
cursor must yield an empty final page. The helper makes 23 bounded calls and
adds one duplicate of an existing read policy, with public restoration of both
original names/documents after failed/lost writes or cancellation. All 180 cases
pass against reviewed Core `590e0ce046b028293ebb2cc23477b1ff55ac6216`; ordered
reports/schema and SDK pins remain unchanged. Independent SDK/race regressions
and full local quality pass. The [policy pagination native refresh](docs/testing/M1-policy-pagination-native-evidence-2026-10-05.md) executes both policy helpers at
the exact merged pair; historical fuzz sources and final-candidate gates remain separate. AWS reference
and dedicated amd64 performance stay deferred; CLI/M1/C1/C2 gates remain open.

## Foundation checks

[Local verification and cost controls](docs/engineering/local-ci.md) describe the
focused self-hosted PR checks and deliberate full/native checkpoints.

The [disposable Git fixture regression](docs/testing/foundation-git-fixtures.md)
checks strict cleanup without background maintenance writers.

Development tools install inside the ignored `.tools/` directory. Python 3.14.7
is pinned for CI; PyYAML, actionlint, ShellCheck, and Gitleaks have version and checksum pins.

```sh
make tools
make hooks
make check lint test secrets
```

See [bootstrap status](docs/engineering/bootstrap-status.md) for M0 closure evidence and current limitations.

## License

[BSD-3-Clause](LICENSE).

The [rejected session allocation checks](docs/testing/M1-rejected-session-allocation.md)
add 66 bounded component observations for invalid inputs, failed authority,
entropy/cancellation/audit failure and session quota rejection. Real live and
retained counts, empty results and positive lifecycle controls establish local
non-allocation evidence alongside public SDK preservation. Product sources and
report inventories stay unchanged; final candidate acceptance remains open.

The [protected-role frame-arrival component](docs/testing/M2-catalog-role-frame-arrival.md)
adds canonical validation and local command/receive ordering before accepted
pipe delivery. Full native Owner/controller/observer qualification remains open.

The admitted [combined protected-role fixture control](docs/milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md)
and [FC01–FC14 Test Design](docs/milestones/M2-bootstrap-control-plane/catalog-role-fixture-control-test-design-v1.md),
under [Core #239](https://github.com/gonz0w/aervium-core/issues/239), refine the missing
authenticated controller bridge, full Owner/fixture lease, observer and supervisor
in one review batch. Design/source review supplies no implementation or native qualification; the subsequent host batch is linked below.

The combined fixture-control design was admitted through [Core PR #240](https://github.com/gonz0w/aervium-core/pull/240),
merge `f099fb17fc8593c31f31e52a6e381c5e0ab5d7cb`.
[Host fixture and isolated observer driver evidence](docs/testing/M2-catalog-role-fixture-integration.md)
is tracked by [Core #241](https://github.com/gonz0w/aervium-core/issues/241) under #110.
The batch composes both peers, bounded permits, real process joins and independent
teardown with synthetic source/kernel/server/VM authority. No new installed native
executable or native baseline is admitted; complete native/resource/runtime and
release gates remain open. GitHub owns live status, priority and dependencies.

The [dated cross-repository Python tooling review](docs/engineering/python-tooling-review-2026-10-13.md)
records current artifacts, import/input boundaries and a proposed bounded advisory
disposition under Core #76. The advisory, vendor metadata differences, unexecuted
native/delegated paths and builder-upkeep gate remain visible. GitHub owns live
review status; this record changes no interpreter pin or scanner policy.

The [root process/fd-handoff batch](docs/testing/M2-catalog-root-processes.md) adds private fixed helper launch, owned process/pipe/route joins and bounded foreground supervision. Real host children and synthetic authority seams supply no native entry, PostgreSQL source admission or complete controller/fixture acceptance.

[Packet-backed root/Owner dialogue](docs/testing/M2-catalog-packet-dialogues.md) composes independent phase/transport and worker cleanup with distinct observer admission; installed callers and full native/controller/fixture gates remain open.

[Two-peer root controller composition](docs/testing/M2-catalog-controller.md) combines source/seal/process/packet/observer components, four opening reservations and local terminal joins. Its constructor is host/synthetic only; installed/native PostgreSQL and same-VM qualification remain open.

[Native packet primitive candidate](docs/testing/M2-native-packet-measurement-candidate.md) binds an unexecuted test binary and explicit six-case review plan; `measure-packet` is a later bounded same-lease experiment, with installed/native catalog gates still open.

The [p5 packet replacement review](docs/testing/M2-native-packet-p5-candidate.md)
refreshes the exact unexecuted candidate for current FreeBSD p5 and merged test
inputs; maintainer source/build/binary/plan review precedes native measurement.

The [packet entry refusal and corrected candidate review](docs/testing/M2-native-packet-entry-admission.md)
retains the actual failed entry after clean same-lease preparation and verified
teardown. The exact three-variable guard now accepts any enumeration order;
review of the replacement binary precedes a fresh run. No primitive pass is claimed.

The [root credential refusal and explicit launcher review](docs/testing/M2-native-packet-root-admission.md)
records the next actual failed entry after clean preparation and verified teardown.
Earlier entry guards passed, but all six primitive cases remain unrun; the fixed
root UID/GID/group launcher requires a new exact source/build/pin review.

The [packet record-semantics observation and replacement](docs/testing/M2-native-packet-record-semantics.md)
records all six attempted cases: ABI/limits/rights/cancel completed without reported
failure; short-read and empty-record predicates failed. Aggregate qualification
remains failed. Corrected bounded probes preserve strict endpoint rejection and
require a new exact candidate review before execution.

The [October 16 packet preparation observation](docs/testing/M2-native-packet-preparation-observation-2026-10-16.md)
records an SSH banner timeout before the reviewed replacement binary could run.
No package mutation started; all six cases remain unrun in this attempt.
Independent complete teardown and unchanged-input checks passed.

The [packet cleanup observation and correction](docs/testing/M2-native-packet-cleanup-scope.md)
records complete fresh preparation and all six case bodies, with two deferred
registry-check failures. The replacement verifies each pair and the final global
registry at their proper cleanup scopes; exact candidate review precedes execution.

The [October 16 root packet qualification](docs/testing/M2-native-packet-qualification-2026-10-16.md)
passes all six admitted cases after fresh clean preparation, including pair-owned
and final global cleanup. Independent outer teardown/input checks pass. This
bounded primitive result leaves installed/catalog/runtime/release gates open.

The [original-root installer custody source](docs/testing/M2-installer-admission-source.md)
connects fixed root/config/target/environment-lock custody. Native cluster/auth
collection, durable state and provision/restart acceptance remain open.

The [retained native installer/worker source](docs/testing/M2-installer-native-composition.md) connects original
root/config/targets to cluster/process/auth/socket guards and the fixed worker.
Native qualification, complete catalog and durable provision/restart remain open.

The [fixed durable control transaction source](docs/testing/M2-durable-control-transactions.md)
adds concrete registration, independent time/attempt transactions and account-locked
restart control metadata loading. Complete state/audit hydration, worker transaction
IPC, native acceptance and durable commands remain open; activation still refuses.

The [bounded durable restart composition](docs/testing/M2-durable-restart-composition.md) adds fixed worker transaction routing and full locked state/audit/endpoint hydration. It preserves null native admission and disabled commands; actual provision/restart and steady service ownership remain open.

The [finite atomic provision source](docs/testing/M2-fresh-provision-source.md) holds one outer transaction across fixed Begin/Prepare/Commit stages and inserts bootstrap, endpoint and audit state together. Root key/profile publication and real durable workflow qualification remain open; activation still refuses.

The [sustained owner and original-root installer source](docs/milestones/M2-bootstrap-control-plane/service-installer-source-v1.md)
connects retained restart custody to bounded same-worker service operations and
adds exclusive installer artifact publication. The [fixed root producer](docs/milestones/M2-bootstrap-control-plane/fixed-provision-producer-source-v1.md)
now connects actual generation/guarded Seals, staged SQL commit and one-time
profile delivery source; [held STS reads](docs/milestones/M2-bootstrap-control-plane/durable-runtime-read-source-v1.md)
use current SQL authority. Native acceptance and activation still refuse.

The connected `aervium-ctl` source routes provision, read-only compatibility
status and foreground start through original custody. The [durable IAM continuation](docs/milestones/M2-bootstrap-control-plane/durable-iam-source-v1.md)
connects Console users/roles/details, current-policy authorization, mutations,
role sessions and bounded audit export. Original SQL commit precedes responses;
file flush precedes export checkpoint. Commands still refuse before acquisition
at the native gate. Actual provision/restart, private-material and Console/native
qualification remain unrun; source checks establish no runtime readiness.

## Development method

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and [contribution guide](CONTRIBUTING.md).
The existing GitHub workflow owns live work; product/platform requirements,
verification and operational authority remain local to Aervium Core.
