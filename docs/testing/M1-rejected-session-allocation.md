# M1 rejected session allocation

Approved scope: STS-SESSION-001, STS-TRUST-001, IAM-SIGV4-003,
IAM-ATOMIC-001 and M1-AUDIT-001 in the [M1 TDD](../milestones/M1-compatibility-identity/TDD.md).
These are Core T2 component regressions, supplementing the independent public
SDK input/trust checks in maintainer-merged
[Conformance #88](https://github.com/gonz0w/bsdcloud-conformance/pull/88) and
[Conformance #93](https://github.com/gonz0w/bsdcloud-conformance/pull/93).
No product code, API, dependencies or Conformance report schema changes.

Public IAM reads cannot prove a rejected AssumeRole allocated no inaccessible
session. The tests call the real identity execution boundary and compare the
complete aggregate `Counts` snapshot used by the documented operator
[`/health` surface](developer-identity-probe.md#operator-health-and-diagnostic-acceptance).
The configured clock is fixed. Both live and retained counts must agree with
independent literal fixture expectations; expiration cannot hide a new record.
Every rejection additionally requires the exact modeled code/status and an empty
result, so failed requests cannot expose credentials without retaining a record.

| Regression | Rejection coverage | Allocation/preservation control |
| --- | --- | --- |
| `TestRejectedSessionInputDiagnosticCounts` | 38 cases: required omission/empty, duplicate/unsupported field, name and ExternalId boundaries/pattern, duration syntax/local limits, malformed/foreign/non-role and valid absent ARNs | One live and one expired retained session survive every rejection, with unchanged users/roles/keys and complete held credential fields; admission is never invoked. Authorized issuance then reclaims only the expired record and adds one usable session; role deletion removes all session records. |
| `TestRejectedSessionAuthorizationDiagnosticCounts` | 15 cases: root without identity allow, other direct user, identity/trust deny, omitted/wrong/case-changed ExternalId through its 1224th character, boundary deny in either statement order, chaining, disabled/deleted key, recreated user and foreign account | No admission, result or new record; complete aggregate counts remain equal. The existing complete credential binding remains equal and still identifies after source-key/user/trust changes. |
| `TestRejectedSessionCommitDiagnosticCounts` | 12 cases: key/secret/token entropy failure, real credential collision, exhausted generation, cancellation before/during admission, refused/panicking attempt/result audit and nil admission | Literal audit-stage order and role-ID binding require the intended failure point. Existing live/retained objects remain equal, complete original credential bindings remain equal and identify, and no result escapes. |
| Existing `TestSessionQuotasExpiryAndConcurrency` | One additional quota rejection at 1000 live/retained sessions | Reuse its existing concurrent setup. The extra request cannot enter admission or allocate. Health-style reads retain all expired records; authorized reclamation returns to exactly one live/retained session. |

The batch adds 66 bounded rejection observations. It reuses the existing
1000-session quota setup rather than allocating another large fixture. Positive
issuance, expiration, reclamation and deletion controls show that the observer
changes when real state changes. Randomness/clock/admission injection is confined
to in-memory test fixtures; counters are real, not mocked.

Commit-failure fixtures keep their original sessions live. Authorized attempts
can reclaim expired records before a later entropy/audit failure; this evidence
requires no new session allocation, not unchanged housekeeping for all possible
failed requests. Public field/policy preservation remains the independent SDK
suite's evidence. Query parsing/signing, token verification, TLS and raw error
correlation retain their separate component/conformance coverage; these tests do
not claim to be new wire observations.

Focused ordinary/race checks cover `internal/identity`, including the original
concurrent quota/rollback/lifecycle tests. Repository, module, whole-repository
static/security/vector and foundation checks are required by the selected CI
lane. Exact signed-head evidence is recorded in the PR. A second SDK/operator
run is unnecessary for this test-only batch; probe/product sources are unchanged.

This supplies the local component allocation evidence missing from public input
preservation checks. It does not refresh historical native or extended-fuzz
candidate pairs or close M1/C1/C2 acceptance. CLI artifact/workflow review,
final field/input traceability and the intentional reviewed-candidate native/
fuzz/artifact checkpoint remain open. AWS reference and dedicated AMD64
performance remain deferred by the maintainer.
