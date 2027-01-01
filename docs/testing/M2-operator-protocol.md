# M2 portable operator protocol

Refs [Core #111](https://github.com/gonz0w/aervium-core/issues/111) and
[#113](https://github.com/gonz0w/aervium-core/issues/113), under #110/#105.
Authority: [admitted operator v1 design](../milestones/M2-bootstrap-control-plane/operator-contract-v1.md),
[OP-P/OP-N Test Design](../milestones/M2-bootstrap-control-plane/operator-test-design-v1.md),
admitted by [PR #306](https://github.com/gonz0w/aervium-core/pull/306), canonical
`34067779b6441b32af923503aac20514052252b6`.

## First provision observations

The [bootstrap checker](../getting-started.md#diagnose-an-interrupted-first-provision)
applies `ClassifyFirstProvision` to a single synthetic observation of the
original installer attempt, before service activity. Use `--observe` separately
from `--restore-target`. The optional inventory still checks the source config.

Copy [the example](../../tools/bootstrap-check/testdata/provision.example)
into a trusted directory. Supply a regular file of at most 4096 bytes with
each field exactly once, one `name=value` per line. Use lowercase hexadecimal
environment and key IDs, a 12-digit observed account, decimal counters and
watermark, and literal `true` or `false` flags. The configuration supplies
the expected account. Both key ID values must be empty before key creation.
Use `absent`, `complete`, `invalid` or `unknown` for the seven presence fields.
Unknown observations, retained failure or unconfirmed cleanup require recovery.

| Observation | Meaning for this fixture |
| --- | --- |
| `installed-empty` | Installation present, no key, registration, account or profile effects |
| `key-only` | Key present before registration |
| `registered-only` | One lifetime and attempt row, zero to four reservations, no account or profile |
| `committed-undelivered` | Account present after four reservations, profile absent |
| `complete-profile` | Same account state with profile reported complete |
| `not-compatible` | Installation, binding, catalog or configured identity mismatch |
| `recovery-required` | Uncertain or inconsistent evidence, including unexpected first-attempt counts |

Only installed-empty and complete-profile return zero. All other classifications
return 1 without a success line. Invalid fixture syntax also returns 1 with a
fixed input diagnostic. Invalid options return 2. These are developer tool
results. No observation proves freshness, commit, credential delivery or
cleanup, or grants permission to retry or start a service.

The [observation tests](../../tools/bootstrap-check/observe_test.go) vary
installation, binding and catalog evidence across all five phases from
installed-empty through complete-profile. Unconfirmed cleanup or a retained
failure takes precedence over a known incompatibility. Starting from each
zero-exit state, an invalid catalog alone yields `not-compatible`. Making
any one of the other six presence fields unknown must instead yield
`recovery-required`, including when the field follows the catalog in the
input. Neither outcome permits a retry or produces success output.
A temporary Go overlay moved the installation compatibility check ahead
of the unknown-state check in [Classify](../../internal/operatorprotocol/observation.go).
The mixed observation test failed on the resulting diagnostic. Both
package race suites passed with the unchanged classifier.

For both zero-exit states the checker rejects duplicate catalog fields and a private
`pg_attver` option supplied as a field or as the catalog value. Only the
fixed input diagnostic is emitted. The detached checker cannot establish
that a producer actually compared the private versions.
The tests also compare the same reservation counts before and after
account creation, with and without profile delivery. Each refusal checks
the exact diagnostic, exit status and absence of success output.

## Writer compatibility before account access

The [writer regression](../../internal/statecontrol/recovery_test.go)
uses the [public backup vector](../milestones/M2-bootstrap-control-plane/backup-manifest-vectors-v1.json)
to exercise the [v1 installation manifest](../milestones/M2-bootstrap-control-plane/schema-manifest-v1.md).
It checks 33 incompatible inputs. These include a missing or duplicate row,
singleton zero or two, zero or two in each of 14 contract fields, and a
changed inventory digest.

For each input, [discovery](../../internal/statecontrol/discovery.go)
must read the original anchor, reject the installation and return no
binding. In a separate session, discovery first commits with the valid
manifest. The test then replaces the manifest on that same session before
[loading state](../../internal/statecontrol/hydration.go). The new
transaction must check again and return no partial state. Both refusals
require rollback to idle without an account read or commit. A downstream
account error alone would fail the test.

Temporary host overlays skipped the discovery check and the streaming
restart check separately. Each failed at the corresponding assertion.
These intercepted transactions exercise the operator's storage dependency.
They do not establish live catalog compatibility, native custody, listener
readiness or acceptance of a final installation.

## Complete portable boundary

`internal/operatorprotocol` composes the existing durable configuration parser and
signing-secret shape codec with the operator's request, one-time profile, redacted
result/failure and detached bootstrap-state classification contract. It imports
no process/file/network/SQL implementation and registers no CLI or service.
No original owner, Seal/reservation permission, COMMIT receipt or cleanup proof
can be constructed from these bytes or observations.

Requests admit exactly three arguments after the executable and bind the supplied
config path to the existing parser's fixed control filename; inherited case-sensitive
PG names reject. Profile creation derives account/endpoints from the validated
config, checks the exact environment/base32 signing-key/base64 shapes, copies public
CA bytes and emits the fixed ten-member document. The strict bounded reader rejects
duplicate decoded names, unknown/nested/type/version/trailing inputs and foreign
config bindings. Member order, compact encoding and the single final LF must match
the independent canonical bytes exactly. Its public-CA check is **byte/base64 shape only**; actual X.509
validity, chain/private matching/time and registry/envelope ownership remain native
producer/client integration requirements. Test `30 00` bytes are a public shape
fixture, not a valid certificate or generated credential.

Successful-result encoding accepts only the three designed action/state pairs;
profile path is derived and appears only for provision. Failure encoding emits one
fixed category and exit2/exit3; neither path writes an output sink. Callers must
complete original cleanup before any actual output. Formatting requests, profile
inputs/profiles and snapshots redacts their contents; raw rejected data is absent
from returned errors.

The bounded snapshot model distinguishes installed-empty, key-only, registered-only,
committed-undelivered, complete-profile, not-compatible and recovery-required.
Byte context equality, nonzero IDs, 4,096-row/2^24-attempt and UTC pair bounds
are checked on supplied metadata. Per-row native census/clock/commit authority is
not established. Incomplete ordering, unknown observations, retained failure and uncertain cleanup
cannot become complete/fresh observations. A complete snapshot is the supplying
observer's metadata claim only; it is not inspected native state, a health report,
permission to resume/rebootstrap, disclose a profile or enable runtime writes.
Classifications and result states have distinct types; encoding supplies no
physical COMMIT or lifecycle authority.

## Executed host coverage and limits

Independent literal tests were written first; the initial preimplementation build
failed because the package had no non-test source. That is a build-red observation,
not native or behavioral qualification. After implementation the new package passed
`go test -race ./internal/operatorprotocol -count=1 -timeout=60s` with two Go CPUs
and original bounded process supervision/confirmed teardown.

| Test | Portable design coverage |
| --- | --- |
| TestExactRequestAndExistingConfigBinding | OP-P01 exact grammar, existing strict parser, PG routing rejection, explicit config binding and zero request |
| TestProfileIndependentLiteralAndStrictParsing | OP-P02 independent canonical literal, noncanonical-order/whitespace/LF rejection, exact binding, zero/nil refusal |
| TestProfileRejectsMalformedOrForeignFields | OP-P02 duplicate decoded names/unknown fields, invalid UTF-8/BOM/nesting/types/version/trailing input, base32/base64/endpoint/context bounds and 8,192-byte CA byte limit |
| TestLiteralResultsAndFailureCategories | OP-P03 independent result literals, cross-action/unknown states, derived profile path, exact failure classes/exit codes |
| TestDetachedBootstrapStatesAndStickyUnknown | OP-P04/05/06 supplied-model phase ordering, registered-only/undelivered/unknown/incompatible/cleanup and enum refusal; no actual operation/COMMIT proof |
| TestSnapshotContextCounterAndTimeBoundaries | OP-P04/05/06 expected/observed account/environment/key context, missing/malformed/foreign IDs, counter/lifetime and exact UTC pair bounds; no native binding proof |
| TestRequestConfigCopiesCannotReplaceOriginalBinding | OP-P01/03/07 returned config copies can be zeroed or replaced with foreign valid metadata without changing the original request/control/profile binding |
| TestRedactedFormattingAndDetachedCopies | OP-P07 bounded diagnostics and independent returned profile bytes; no actual output/publication or physical cleanup barrier |

A final external alias regression failed in both zero/foreign-config cases with
an overlay of the original getter, then passed after the getter returned an
isolated Config value copy. Consumers can no longer replace the request's original
control/profile binding through returned metadata. The corrected eight-test race
run and 138-test foundation pass have separate source-bound receipts; the earlier
seven-test/full-CI pass remains bound to its superseded source. No qualification
is transferred across this source correction.

Required repository checks and exact-candidate full CI remain the PR gates. The
unchanged conservative selector chooses full quality for this new source package;
no target inventory or check policy is weakened. Original logs/source hashes,
independent review, signatures/DCO and exact required CI links belong with the PR.
The subsequent protocol regression batch adds `FuzzOperatorProfile`,
`FuzzOperatorRequest` and `FuzzOperatorSnapshot` to the full 30-second-per-target
CI inventory. The profile target checks accepted bytes against an independent
ordered-field/base32/base64/URL/context oracle and verifies detached input/output.
The request target varies config/action/path/environment and requires original
config/result binding to survive caller mutation. The snapshot target uses an
independent table of the five permissible phase prefixes, arbitrary presence and
numeric boundaries, and sticky failure/cleanup checks. Seeds include valid phases,
malformed documents, duplicate members, noncanonical LF, forbidden PG routing,
invalid enums and oversized input. These are portable regression targets;
release-duration, native and actual producer/client qualification remain separate.

OP-P native-authority/preservation assertions and every OP-N family retain actual
installation/SQL/crypto/ownership/time/profile/client/resource/crash acceptance.
The installed administrator connection binding, null native catalog baseline,
full startup/runtime composition and safe undelivered-key recovery remain blockers.
No real account, credential, CA, file/lock, DB connection, native attempt or listener
is created. FreeBSD durable qualification and preserved OpenBSD developer
compatibility remain separate. M1 CLI/bundle/API and compiled grants/SQL are unchanged.
