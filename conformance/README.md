# Aervium Conformance

This component lives in `conformance/` inside the combined repository. Start with
[root README](../README.md), [root contributing](../CONTRIBUTING.md), and
[component guidance](CONTRIBUTING.md). Run component-local commands from
`conformance/`; use root `make monorepo-source` or execution-gated
`make monorepo-full` for combined acceptance. Install hooks only once with
`make hooks` from root. Nested GitHub metadata is [inert source](.github/README.md).
Historical receipts retain their original inputs and qualify no new cutover.

Live work: [shared private Project](https://github.com/users/gonz0w/projects/4),
[stable roadmap index](docs/milestones/github-roadmap-index.md) and
[GitHub workflow](docs/engineering/github-workflow.md).

Formerly BSD Cloud. See the [rename guide](https://github.com/gonz0w/aervium-core/blob/main/docs/engineering/aervium-rename.md)
for the module/command and CI transition. Historical evidence and signed fixture
inputs retain their original names.

Black-box compatibility and end-to-end test suite for Aervium.

This component treats both AWS and Aervium as external systems. It must not depend on internal controller packages, database schemas, or privileged host access for compatibility assertions.

**Current phase:** M1 identity, user/key/policy and role/session SDK conformance. Design approved in
[Core PR #4](https://github.com/gonz0w/aervium-core/pull/4).

Local operator health/counter/audit acceptance and
[process reset](docs/testing/process-reset.md) and
[independent-fixture isolation](docs/testing/fixture-isolation.md) and
[lost-response recovery](docs/testing/response-recovery.md) and
[fail-closed startup](docs/testing/startup-rejection.md) and
[upgrade/rollback](docs/testing/upgrade-rollback.md) checks are implemented. The
[performance operator harness](docs/testing/performance.md) is available for
the recorded 100-user/32-client/10,000-request workload; measured acceptance
requires a dedicated 2-CPU/2-GiB FreeBSD environment. The
[October 9 local qualification](docs/testing/M1-local-qualification-2026-10-09.md)
passes both native BSD suites, all 788 operator cases per OS, eleven extended
fuzz targets, offline CLI/SDK workflows and dated artifact review at merged
Core `5a92996` / Conformance `d6755fb` with Go 1.27.2. Full source/binary/inventory/
corpus and teardown checks pass; historical failures keep their own sources.

The [Go 1.27.2 security review](docs/engineering/go-1.27.2-security-review.md)
and merged [Core #65](https://github.com/gonz0w/aervium-core/pull/65) certificate
correction are included in this selected C0 developer preview. Evidence review
and [personal local testing](docs/testing/maintainer-local-testing.md) remain
next. The guide provides a focused 180-case SDK/diagnostic check and running-
instance TLS/health, shutdown and restart instructions. It records no personal
acceptance or released C1/C2 claim.

Current source builds use the [combined Go toolchain](../docs/engineering/go-1.27.5-security-review.md).
The October 9 Go 1.27.2 preview and personal-testing evidence above are historical;
they do not qualify the patched compiler or imply new native acceptance.

All 23 operation/input/result rows and ten PRD requirement families are reconciled
in the current readiness record. Independent [raw signed GET/POST lifecycles](docs/testing/raw-query-transport-contract.md)
cover all 23 operations with paired negatives and public state/cleanup checks
inside the existing 180-case primary report.

The [bounded AWS reference plan](docs/testing/M1-aws-reference-plan-2026-10-08.md)
prepares the seven required M1 observations, limits, normalization and cleanup
checks for possible later use. AWS-specific preparation, account setup and live
execution are deferred until local work is complete and @gonz0w has tested the
project personally, then chooses whether to resume. Local completion and personal
testing do not authorize AWS calls or establish AWS equivalence. Reference-dependent
C1/C2 claims remain unverified; no AWS setup task is currently requested.

## Local identity probe

```sh
make tools go-tools
make check lint test secrets go-quality
make go-build
bin/identity-probe -roles -bundle /absolute/path/from/aervium-dev/credentials.json
```

Or start and stop the Core executable with the local operator runner:

```sh
python3 tools/run-local-probe.py --roles --server /absolute/path/to/aervium-core/bin/aervium-dev
```

Add `--diagnostics` for the operator health/counter and private runtime audit
checks described below. Reports are published after shutdown and fixture cleanup.

The report SDK field uses linked Go build metadata. Identity reports retain the
root/STS format. IAM, role and diagnostic suites report root/IAM/STS. To check an older
label, verify the retained binary against its evidence hash, then run
`sh tools/go.sh version -m -json /path/to/retained/identity-probe` from
`conformance/` and compare its dependency versions with the label.

The [SDK response field checks](docs/testing/sdk-field-contract.md) map user,
role, key and role-policy assertions to the approved contract; the readiness
review separates current field/input source coverage from pending final execution
and reference outcomes. The [23-operation inventory](docs/testing/M1-operation-traceability.md)
maps every supported operation to existing positive/negative cases and records
strengthened SDK error/status/request-ID checks and their wire-decoding limits.

The [success-envelope checks](docs/testing/query-success-contract.md) validate
all 23 scoped response shapes before primary SDK decoding, including empty
results, correlated request IDs and modeled default/optional fields. The separate
[ten-minute synthetic fuzz checkpoint](https://github.com/gonz0w/aervium-core/blob/df6cebbfa4a674c0010f3552fa15055dd537ceeb/docs/testing/M1-query-success-fuzz-evidence-2026-10-04.md)
passed and its evidence was maintainer-reviewed/merged; final-candidate acceptance
remains open. The [ListUsers pagination checks](docs/testing/user-pagination-contract.md)
cover known first/next/final pages, complete fields, cursor bindings, controlled
deletion/insertion between pages and public cleanup within the existing case.
The [ListRoles pagination checks](docs/testing/role-pagination-contract.md) add a
known three-role walk, complete fields, omitted/maximum page sizes, empty results
and cursor rejection checks, plus controlled unseen-role deletion/replacement
between pages with surviving fields and public restoration. All 180 cases pass locally;
the [native refresh](docs/testing/native-bsd.md#verified-role-pagination-refresh--2026-10-04)
executes both role helpers at the exact merged pair; final-candidate acceptance
remains separate.
The [ListUserPolicies pagination checks](docs/testing/user-policy-pagination-contract.md)
add three exact ordered pages, omitted/maximum sizes, cursor/size rejection, an
empty end page after temporary-policy removal and complete public restoration
inside the existing case. All 180 local cases pass; the [policy native refresh](docs/testing/native-bsd.md#verified-policy-pagination-refresh--2026-10-05) executes
both policy helpers at the exact merged pair. Historical fuzz sources stay unchanged.
The [ListRolePolicies pagination checks](docs/testing/role-policy-pagination-contract.md)
add the equivalent bounded three-name walk, size/cursor rejection, empty end
page and original name/document restoration within first-role-policy-page.
All 180 local cases pass; the policy native refresh above executes this helper.
Historical fuzz sources and final-candidate acceptance remain separate.
The [rejected-mutation state checks](docs/testing/rejected-mutation-state.md) add
immediate public reads to twenty-two existing rejection cases, requiring known
user/role fields, key metadata and policy names/text to survive.

The [session result checks](docs/testing/session-result-contract.md) require
complete credential/identity fields and request-bound expiration for all eight
successful primary AssumeRole calls, including duration bounds, ExternalId and
rebound trust. Repeated names must produce distinct key IDs, secrets and tokens.

The [lifecycle field checks](docs/testing/sdk-field-contract.md#lifecycle-reads-and-recreation)
also require complete authorized User/Role reads, exact caller identity despite
policy denial or source-key deactivation, and complete recreated-user/key fields.
Thirteen existing cases are strengthened without extra calls or resources.

The [current eleven-target checkpoint](https://github.com/gonz0w/aervium-core/blob/665e5ba7b1e245acb0726f2f3ad7fc5213d377fa/docs/testing/M1-release-fuzz-evidence-2026-10-04.md) passes one sequential run at
maintainer-merged Core `092dba2335546c77ce75a62ce6f4d1b39938e369` and Conformance
`8cc2213896d5d96a7db543d47d3634712491eae9`: 368,727,058 executions, each target
with at least 605 observed mutation seconds. All eight Core and three Conformance
targets start with empty isolated generated-corpus caches and four workers.
Independent verification checks the complete declared inventory, Git source blobs,
pinned Go archive/distribution, sequential timing, log/PASS/exit, generated corpus
and populated module caches. The aggregate evidence was maintainer-reviewed/merged in [Core PR #39](https://github.com/gonz0w/aervium-core/pull/39),
with companion [Conformance PR #40](https://github.com/gonz0w/aervium-conformance/pull/40). Final release-candidate selection/refresh remains
separate; these macOS mutation results do not extend the native BSD checkpoint
to later documentation or release SHAs.

The [raw Query error checks](docs/testing/query-error-contract.md) require
complete IAM/STS error envelopes and correlated request IDs for existing negative
and truncated-request recovery cases, with a bounded synthetic XML fuzz target.

The SDK client uses only the owner-only developer bundle, explicit CA and literal
HTTPS loopback endpoints. It rejects redirects and ambient credential/proxy use.
Its identity/IAM JSON report includes case booleans and no credentials. Use `-iam` for the user/key subset; omit both flags to run only the identity/signing probe. This operator fixture is the
approved bootstrap boundary; API assertions remain independent of Core internals.
No AWS reference calls or infrastructure provisioning occur.

Pinned Go SDK root v1.47.3 / IAM v1.64.4 / STS v1.51.4 supplies real GetCallerIdentity requests
and the signer. `cmd/signing-vectors` emits six fixed synthetic vectors;
`testdata/sdk-vectors.json` is a reviewed copy of Core's verifier fixture. CI
regenerates and compares it exactly. Change both reviewed copies together when
updating the signer; never put live credentials in fixtures. Runtime and analysis
dependency review is in [Go dependencies](docs/engineering/go-dependencies.md), with the
[October 15 grouped patch review](docs/engineering/sdk-patch-review-2026-10-15.md)
covering credentials v1.20.9, Smithy v1.28.5 and their selected module graph.
The [CLI artifact preflight](docs/engineering/awscli-artifact-review.md) records
verified installer inputs and unresolved dependency review. The
[isolated-use proposal](docs/engineering/awscli-isolated-use-review.md) traces
advisory prerequisites and specifies a disposable QEMU client with mandatory
network/resource/credential qualification. Its bounded scope is approved in
[Conformance #94](https://github.com/gonz0w/aervium-conformance/pull/94). The
[offline runner](docs/testing/cli-isolation.md) qualifies the unchanged Linux CLI
using synthetic inputs and records exact source/artifact hashes. The [manual CLI/SDK workflows](docs/testing/client-workflows.md) implement the
two approved public API lifecycles with a shared real session-expiry wait.
Candidate execution evidence is recorded separately from full M1 acceptance.

`make go-quality` runs formatting, module verification, vet, tests/race,
Staticcheck, govulncheck, focused gosec, JSON/error/success-envelope fuzzing, fixture regeneration and
FreeBSD amd64/arm64 plus OpenBSD amd64 cross-builds. The local SDK run validates
the bootstrap identity and rejects tampering, unsigned/expired/wrong-scope
requests, duplicate fields and unsupported IAM/STS operations. It does not claim
full M1 acceptance: final release-candidate native BSD/operator evidence,
bounded AWS reference, extended fuzz and performance evidence remain separate.

The [M1 supported-input audit](docs/testing/M1-input-coverage-audit-2026-10-05.md)
maps all 23 operations to existing coverage and concrete remaining tests. Its
first batch expands [ListAccessKeys pagination and empty results](docs/testing/key-pagination-contract.md)
inside existing cases, preserving the 180-case SDK/operator report inventory.
Local validation is separate from historical native and final release evidence.

The [role input boundary batch](docs/testing/role-input-boundary-contract.md)
adds omitted-field defaults, role duration/Description boundaries and a usable
43200-second session with mandatory public restoration and revocation checks.
The [required role/session input checks](docs/testing/required-role-input-contract.md)
add 16 raw signed omission/empty rejections across five operations, complete role
inventory/trust preservation and bounded cleanup.
The [required role-policy input checks](docs/testing/required-role-policy-input-contract.md)
add 16 signed rejections across the four policy operations, with exact policy
text/inventory preservation and live session access after every rejection.
The [required user-policy input checks](docs/testing/required-user-policy-input-contract.md)
add 16 signed rejections, preserving users, key metadata, original and bootstrap
policy names/texts, explicit deny and usable caller identity.
The [required user/key input checks](docs/testing/required-user-key-input-contract.md)
add the final ten required-field rejections, preserving users, all three known
keys, policies, live user access and authentication under both probe keys. Together,
these helpers cover all 29 required operation/field pairs in the approved subset
(58 missing/empty rejections) while preserving the report inventory. Other input
bounds, reference and final-candidate gates remain open.

The [role-session key target checks](docs/testing/session-key-target-contract.md)
add eight signed omitted/empty target rejections across all four key operations,
with explicit-target key creation, deactivation, reactivation and deletion under
the existing session. A scoped temporary policy and one additional key are
removed, preserving original key/role/policy state and usable user/session
identities. The report inventory remains unchanged.

The [optional IAM user target checks](docs/testing/optional-user-key-target-contract.md)
add twenty signed empty/missing-target rejections for GetUser and all four key
operations under bootstrap and ordinary-user credentials. Each preserves both
users, all three known keys, policies and authentication under both probe keys.
No successful mutation or allocation occurs; existing reports remain unchanged.

The [access-key ID/status boundary checks](docs/testing/access-key-input-boundary-contract.md)
add sixteen signed controls for UpdateAccessKey/DeleteAccessKey, distinguishing
admitted missing IDs at 16/128 characters from malformed lengths/characters and
invalid status spellings. Every control preserves original keys, policies and
both probe identities, without successful mutation or allocation.

The [existing-user name boundary checks](docs/testing/existing-user-name-boundary-contract.md)
add 53 signed controls across all ten existing-name operations and CreateUser.
They distinguish admitted absent 65/128-character targets from over-limit names,
preserve authorization and complete original state, and regress Core's previous
blanket 64-character validation. The companion fix is merged in
[Core PR #50](https://github.com/gonz0w/aervium-core/pull/50).

The [user creation/path boundary checks](docs/testing/user-create-path-boundary-contract.md)
cover one/64-character names, default/explicit root and 512-character paths,
five successful list prefixes and twenty rejected name/path/prefix inputs.
Complete fields and fresh IDs survive SDK encoding/decoding; fixed-name cleanup
restores the original two-user inventory after failures or cancellation.

The [role creation/path checks](docs/testing/role-create-path-boundary-contract.md)
add the corresponding one/64-character names, root/512-character paths, five
positive prefixes and twenty invalid inputs. Complete role fields preserve
submitted trust, default duration and Description omission; bounded fixed-name
cleanup restores the original roles after failure or cancellation.

The [role-name reference checks](docs/testing/role-name-reference-boundary-contract.md)
add 98 signed controls on all seven remaining RoleName operations under bootstrap
and the existing session. Admitted absent one/64-character names reach lookup or
authorization; five invalid forms reject. Complete roles, policies and live
session access survive every response and independent bounded final verification.

The [role policy-name checks](docs/testing/role-policy-name-boundary-contract.md)
exercise successful one/128-character put/get/list/delete lifecycles and forty
signed administrator/session controls. Only two proven-absent temporary names
are owned, with complete role/policy/session preservation and fresh bounded
cleanup. Existing required-field and RoleName request inventories stay unchanged.

The [user policy-name checks](docs/testing/user-policy-name-boundary-contract.md)
add the corresponding one/128-character lifecycles and forty signed
administrator/user controls. Complete users, three original keys, both original
policy inventories and live probe identities survive each response and fresh
bounded cleanup. Earlier user/key request inventories remain unchanged.

The [user policy-document checks](docs/testing/user-policy-document-input-contract.md)
add allowed whitespace/Latin-1 text, escaped Unicode and the 131,072-character
maximum with exact retrieval. Twenty-eight signed malformed-document controls
preserve existing policies, both Active probe keys and live identities under
bootstrap/user credentials. Fixed-name cleanup restores the complete baseline.

The [role policy-document checks](docs/testing/role-policy-document-input-contract.md)
add the corresponding exact-text character/length lifecycles and twenty-eight
signed bootstrap/session rejections. Complete roles, trust documents, original
policies and active session access survive every response and fresh bounded
cleanup of the one proven-absent temporary name.

The [role creation trust-document checks](docs/testing/create-role-trust-document-contract.md)
add three exact-text character/length lifecycles and fourteen signed malformed
creation controls. One proven-absent name is reused with distinct role IDs;
original roles/trusts, policies and live session access survive each response
and fresh bounded cleanup.

The [trust replacement document checks](docs/testing/update-trust-document-contract.md)
add three exact-text replacements/restorations and twenty-eight signed malformed
reader/absent-role controls under bootstrap/session. Complete fields, original
policies, peer inventory and existing session access survive; fresh bounded
restoration writes only the independently known original trust. Reports and
resource counts stay unchanged.

The [user aggregate-policy quota checks](docs/testing/user-policy-quota-contract.md)
exercise 2,047/2,048-character admission, adjacent overflow, replacement accounting,
whitespace exclusion and capacity recovery after deletion. Six signed bootstrap/
user controls preserve complete policy/key/identity state; fresh bounded cleanup
deletes only two proven-absent names. Reports and resource inventories stay unchanged.

The [role aggregate-policy quota checks](docs/testing/role-policy-quota-contract.md)
add 10,239/10,240-character admission, adjacent aggregate overflow, replacement
accounting, whitespace exclusion and capacity recovery after deletion. Six
signed bootstrap/session controls preserve both roles/trusts, original policy
texts and live session access, with fresh bounded cleanup of two proven-absent
names. Existing report inventories remain unchanged.

The [trust replacement quota checks](docs/testing/update-trust-quota-contract.md)
add 2,047/2,048-character admission, adjacent overflow, repeated replacement and
whitespace preservation. Six signed bootstrap/session controls distinguish quota,
absent-target lookup and authorization, with complete state checks and bounded
restoration of the independently supplied original reader trust. Creation quota
boundaries and final acceptance remain separate.

The [trust creation quota checks](docs/testing/create-trust-quota-contract.md)
add below-limit/exact-limit/whitespace creation cycles with fresh IDs and complete
field/default preservation. Four signed controls distinguish absent-name overflow,
duplicate-name lookup and session authorization. Cleanup owns one proven-absent
fixed name; original roles, policies and live session access survive. Report
inventories remain unchanged, with broader inputs and final acceptance still open.

The [local user policy-count checks](docs/testing/user-policy-count-contract.md)
fill ten slots, replace at capacity, reject an eleventh policy independently of
character size, and verify that deletion frees a slot. Compact temporary denies
add no permission; originals, keys and both probe identities survive. Cleanup
owns ten proven-absent fixed names. This verifies the documented local cap;
final acceptance remains open.

The [local role policy-count checks](docs/testing/role-policy-count-contract.md)
fill ten slots alongside both originals, replace at capacity, distinguish signed
count/grammar/authorization errors and reclaim a deleted slot. Complete roles,
trusts, policy texts and session access survive; bounded cleanup attempts all
nine proven-absent fixed names. The 251-call addition preserves all report entries
and verifies the local cap. Broader grammar and final acceptance remain open.

The [role policy-grammar checks](docs/testing/role-policy-grammar-contract.md)
add admitted object/array forms, duplicate statements and the local 64-statement
boundary. Thirty-four signed controls reject unsupported/malformed replacements
while preserving roles, trust, exact originals/temporary text and usable session
access. Fresh bounded cleanup owns one proven-absent name. The 327-call addition
preserves all report entries; user/trust grammar and final acceptance stay open.

The [user policy-grammar checks](docs/testing/user-policy-grammar-contract.md)
add four admitted object/array/metadata forms and thirty-two signed malformed
replacement controls within the user size quota. Exact original/temporary and
bootstrap policies, complete users/keys and both probe identities survive.
Fresh bounded cleanup owns one proven-absent name; the 457-call addition preserves
all report entries. Trust grammar and final acceptance remain open.

The [trust replacement grammar checks](docs/testing/update-trust-grammar-contract.md)
add five admitted array/metadata/ExternalId forms and fifty-four signed malformed
replacement controls. Complete roles, exact trust/policies and usable session
access survive; a fresh bounded finalizer restores only the known original reader
trust. The 426-call addition preserves all report entries. Creation grammar and
independent array/condition authorization remain open.

The [trust creation grammar checks](docs/testing/create-trust-grammar-contract.md)
add five complete creation/deletion cycles with distinct IDs/defaults and fifty-four
signed malformed creation controls. Complete roles/trusts, exact original policies
and usable session access survive; fresh bounded cleanup owns one proven-absent
fixed name. The 532-call addition preserves all report entries. Independent array/
condition authorization, session/cursor inputs and final acceptance remain open.

The [trust array authorization checks](docs/testing/trust-array-authorization-contract.md)
exercise both principal orders, root delegation without identity allow, both
ExternalId values and explicit deny in both statement orders. Seven fresh sessions
must have distinct complete credentials and work through public IAM/STS APIs;
eight paired SDK/raw denials preserve complete state. Fresh bounded restoration
owns only the known original trust. The 228-call addition keeps reports unchanged.

The [user identity-policy array checks](docs/testing/user-array-authorization-contract.md)
replace only the known original read policy to expose both Action/Resource array
members and orders, unmatched grants and explicit deny precedence. Seventeen
SDK reads allow; nineteen paired SDK/raw decisions deny. Complete users, keys,
policies and both STS identities survive; fresh bounded restoration verifies
original omitted-name access. The 482-call addition preserves report entries.

The [role-session array authorization checks](docs/testing/role-array-authorization-contract.md)
replace both known policy grants before independent Action/Resource decisions.
Seventeen complete SDK reads allow; nineteen paired SDK/raw decisions deny,
forwarding the actual retained session token. Complete roles/trusts, both exact
current policies, empty peer policies and STS identity survive each response.
Fresh bounded restoration attempts both original puts and verifies original
state/access despite earlier cleanup failure. The 350-call addition preserves
report entries and allocates no resources or sessions.

The [session input boundary checks](docs/testing/session-input-boundary-contract.md)
add three complete usable session controls and 32 signed wire rejections for
name/ExternalId bounds, duration representations/local limits and malformed or
admitted absent role ARNs. Eleven public baseline reads preserve known roles,
policies, source user/key and source/retained identities after every group.
Fresh bounded final verification adds no repair writes; outer role/process
teardown owns the issued sessions. The 448-call addition keeps reports unchanged.

The [user-policy cursor mutation checks](docs/testing/user-policy-mutation-contract.md)
reuse opaque cursors across unseen deletion/reinsertion, emitted-name deletion,
reinsertion before the cursor and an empty final page. Complete users, keys,
original/bootstrap policies and source identity survive each group. Fresh bounded
cleanup owns only two independently proven-absent temporary names. The 190-call
addition preserves existing report entries and allocates no user/key/role/session.

The [role-policy cursor mutation checks](docs/testing/role-policy-mutation-contract.md)
reuse opaque cursors across unseen deletion/reinsertion, emitted-name deletion,
reinsertion before the cursor and an empty final page. Complete role fields/trust,
original/peer policies, source user/key and source/retained identities survive each
group, together with the retained session's authorized role read. Fresh bounded
cleanup owns only two proven-absent names. The 252-call addition preserves reports
and allocates no user/key/role/session.

The [access-key cursor mutation checks](docs/testing/key-mutation-contract.md)
use one proven-absent temporary user and three sequential key allocations, with
at most two coexisting. Eight pages cover inactive metadata, unseen/emitted
key deletion and replacement before/after the saved cursor. Complete original
users/keys/policies and both probe identities remain usable. Fresh bounded cleanup
uses only validated allocation IDs; unknown allocations retain failure and belong
to process teardown. The 277-call addition preserves existing report entries.

The [foreign cursor isolation checks](docs/testing/foreign-cursor-isolation-contract.md)
complete all five scoped list families across independent same-account and
different-account fixtures. Foreign key/user-policy/role-policy cursors must
reject in both directions while both fixtures remain usable; successful own
continuations and mandatory temporary-state restoration strengthen the existing
181 isolation cases. Remaining session inputs/allocation and final/reference
acceptance stay separate.

## Foundation checks

[Local verification and cost controls](docs/engineering/local-ci.md) describe the
focused self-hosted PR checks and deliberate full/native checkpoints.

The [disposable Git fixture regression](docs/testing/foundation-git-fixtures.md)
checks strict cleanup without background maintenance writers.

Development tools install inside the ignored `.tools/` directory. Python 3.14.7
is pinned for CI; PyYAML, actionlint, ShellCheck, and Gitleaks have version and checksum pins.

```sh
make tools
make check lint test secrets
```

See [bootstrap status](docs/engineering/bootstrap-status.md) for outstanding M0 gates.

## License

[BSD-3-Clause](LICENSE).

## IAM workflow and cleanup

`-iam` exercises every implemented user/key/inline-policy operation through the
official SDK, with positive/negative cases: defaults, validation, duplication,
missing entities, conflict cleanup, exact-resource/implicit/explicit-deny policy
behavior, preservation after malformed replacement, encoded policy retrieval,
key rotation/status/revocation, sorted pagination and wrong-action markers.
Independent raw signed GET/POST checks correlate XML namespaces/request IDs and
verify key-list non-disclosure and duplicate/unknown field rejection.

Generated run-prefixed users/keys and policy data stay in process memory. A
public API finalizer lists and deletes keys/policies before deleting the user;
cleanup failure marks the report failed. The operator runner then stops Core
and verifies protected fixture cleanup. A canceled/manual failed run can leave
objects until teardown or process reset; review the failed case report before
rerunning. The suite never reads Core's store or imports its packages.

## Role/session workflow

`-roles` includes the earlier identity/IAM probes and adds independent coverage
for all nine role operations plus AssumeRole. The combined suite passes 161
cases locally: role fields/defaults, encoded trust/policies, list markers,
explicit and implicit denies, direct-user vs root trust, ExternalId, repeated
session names, signed missing/wrong/foreign tokens, duration bounds, live role
policy changes, source-key deactivation, prohibited chaining, unsupported
security inputs and deleted/recreated user/role isolation.

The public finalizer removes role policies/roles and user keys/policies/users.
Role deletion invalidates local sessions; no private session introspection or
clock API is used. The separate [client workflows](docs/testing/client-workflows.md)
add real session expiry through both clients; quota failure injection remains
Core component evidence. The latest merged-candidate native checkpoint passes; final native
release acceptance, reference and performance gates remain open.
Every returned secret/token stays in process memory; reports contain case names
and booleans only. The same pinned SDK graph is reused with no new dependency.

## Operator diagnostic acceptance

```sh
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/path/to/aervium-core/bin/aervium-dev
```

The combined suite passes 180 local cases (M1-AUDIT-001 adds 19 checks). This is
an explicitly categorized operator suite under the approved M1 design. It uses
the documented TLS GET `/health` on the original loopback authorities; ordinary
compatibility clients remain restricted to the root Query endpoints. Explicit
CA trust, no proxy/ambient credentials, redirect refusal and host/port allowlists
remain enforced. These checks do not assert that AWS offers this operator route.

Endpoint checks validate schema, fixed action/rejection/latency buckets, separate
listener totals, quota denials, live/retained aggregate counts, health poll
exclusion and non-disclosure of actual generated credentials/tokens/names/IDs.
The clean-fixture workflow creates one extra bootstrap key, role and session;
public API cleanup restores the initial one-user/one-key aggregate state.
`bin/identity-probe -roles -diagnostics -bundle /absolute/protected/credentials.json`
runs endpoint checks only and requires that clean fixture baseline.

The runner's `--diagnostics` additionally checks a bounded private stderr capture
for secret/key and synthetic token/session-name canaries, exact audit fields and
labels, immutable IDs and complete per-request attempt/result ordering. Failures
produce case booleans or a fixed message, never raw records or sensitive values.
No audit capture is retained or published. Wire response/header request-ID
correlation is separately tested; capture grouping does not compare every log ID
to its client response. These local checks do not prove durable production audit
or replace native BSD and measured performance release gates.

## Process reset acceptance

`bin/reset-probe -server /absolute/path/to/aervium-core/bin/aervium-dev` runs
60 operator assertions across graceful and forced same-binary restart. It rebinds
the same TLS authorities, trusts the replacement CA, checks modeled rejection of
old keys/sessions and verifies fresh public state and fixture cleanup. See the
[runbook](docs/testing/process-reset.md) for scope, provenance and remaining gates.

## Independent-fixture isolation

`bin/isolation-probe -server /absolute/path/to/aervium-core/bin/aervium-dev`
runs 181 operator assertions across two different-account and two same-account
processes. Foreign credentials/tokens/keys/markers must reject; matching ARNs
resolve locally, and revocation/deletion in one process leaves the other valid.
See the [runbook](docs/testing/fixture-isolation.md) for controls and evidence limits.

## Lost-response recovery

`bin/recovery-probe -server /absolute/path/to/aervium-core/bin/aervium-dev`
runs 77 operator assertions for truncated signed requests, withheld committed
responses, public-read reconciliation and lost-key cleanup/rotation. See the
[runbook](docs/testing/response-recovery.md) for fault boundaries and evidence limits.

## Invalid startup and fixture permissions

The [unprivileged startup operator suite](docs/testing/startup-rejection.md)
requires 170 assertions across invalid executable configuration and unusable
fixture temporary paths, with public SDK positive controls on the same ports
after every rejection. Run `bin/startup-probe -server /absolute/path/to/aervium-dev`
as a nonroot user. It performs no AWS calls.

## Upgrade and rollback

The [distinct-revision operator suite](docs/testing/upgrade-rollback.md) checks
120 assertions in both directions after graceful and forced shutdown. Supply
two reviewed absolute binaries with different contents. Old credentials and
state must disappear, while the new bootstrap works on the same authorities.
The native lane records both exact source revisions and executable hashes.

The [conditional ExternalId boundary checks](docs/testing/trust-array-authorization-contract.md)
add exact 2/1224-character matching, case-sensitive comparison through the last
character and explicit deny in both statement orders. Four additional complete
sessions work through public IAM/STS, and seven paired SDK/raw denials preserve
known state. Report inventories stay unchanged. Hidden rejected-session allocation
now has local component coverage in maintainer-merged
[Core #53](https://github.com/gonz0w/aervium-core/pull/53); final-candidate
acceptance remains separate.

The [dated Python tooling inventory](docs/engineering/python-tooling-review-2026-10-13.md)
under Conformance #133 supplies source/artifact/import/input evidence to Core #76.
It proposes no pin change or scanner suppression and grants no native/runtime
acceptance. GitHub owns live review status and dependencies.

## Development method

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and [contribution guide](CONTRIBUTING.md).
The existing GitHub workflow owns live work; product/platform requirements,
verification and operational authority remain local to Aervium Conformance.
