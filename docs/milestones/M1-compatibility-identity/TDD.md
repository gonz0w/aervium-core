# TDD — Test Design — M1 compatibility spine and identity

Status: Approved, 2026-10-01; adopted by [design PR #4](https://github.com/gonz0w/bsdcloud-core/pull/4). Owner: @gonz0w.
[PRD](PRD.md), [EDD](EDD.md), [operation contract](operation-scope.md),
[research](../../research/M1-compatibility-identity/manifest.md).
This is the release test plan. The [developer implementation matrix](../../compatibility/M1-identity-probe.md) records the implemented subset and current local evidence; full release gates remain pending.

## 1. Objectives

Prove protocol, authentication, policy denial, identity isolation and the two
developer workflows. Evidence must identify candidate commit, clients, model
commit, OS patch level, expected/observed behavior and intentional differences.
Tests exercise behavior through independent signers/clients, not self-generated
expected signatures or direct-store assertions in conformance tests.

## 2. References

Use the pinned IAM/STS models and AWS CLI 2.37.7 from the research manifest.
SDK module candidates IAM v1.64.1, STS v1.51.1, root v1.47.1 and Smithy v1.28.1
have [verified checksums](../../research/M1-compatibility-identity/module-checksums.json).
Before execution, commit the complete harness module lock and dependency review;
verify the CLI installer/digest rather than using a workstation's unpinned CLI.
Go target: 1.27.1; native targets: patched FreeBSD 15.1 and OpenBSD 7.9 amd64.
Terraform Provider 6.67.0 is source research only in this proposal.

## 3. Traceability and stable IDs

| Requirement | Test IDs | Levels / environments | Gate |
|---|---|---|---|
| PRD-M1-001 | M1-QUERY-001, M1-QUERY-002, M1-ERROR-001 | T1/T2/T4, E0/E1/E2 | C0/C1 |
| PRD-M1-002 | IAM-SIGV4-001, IAM-SIGV4-002, IAM-SIGV4-003 | T1/T2/T4, E0/E1/E2/E4 | C0/C1 |
| PRD-M1-003 | IAM-USER-001, IAM-KEY-001, IAM-PAGE-001 | T1/T2/T4, E0/E1/E2/E4 | C1/C2 |
| PRD-M1-004 | IAM-POLICY-001, IAM-POLICY-002 | T1/T2/T4, E0/E1/E2/E4 | C1/C2 |
| PRD-M1-005 | IAM-ROLE-001, STS-TRUST-001, STS-SESSION-001, STS-IDENTITY-001 | T1/T2/T4, E0/E1/E2/E4 | C1/C2 |
| PRD-M1-006 | IAM-ISOLATION-001, IAM-ID-001 | T1/T2/T4, E0/E1/E2 | C1/C2 |
| PRD-M1-007 | IAM-ATOMIC-001, M1-LIMIT-001 | T2/T7/T9, E0/E1/E2 | C1/C2 |
| PRD-M1-008 | M1-AUDIT-001 | T2/T7, E0/E1/E2 | C1/C2 |
| PRD-M1-009 | M1-RESET-001 | T3/T7/T8, E1/E2 | Developer release |
| PRD-M1-010 | M1-NATIVE-001, M1-CLIENT-001, M1-CLIENT-002, M1-PERF-001 | T3/T5/T9, E1/E2 | C2 |

Tests may have parameterized cases, but these IDs remain stable in source and
reports. Every operation row must have positive and negative T4 coverage under
the relevant family; passing one operation never proves the whole family.

## 4. Unit tests (T1)

- IAM-SIGV4-001: independently signed vectors for method, path, query sorting,
  percent/space encoding, empty payload, raw POST bytes and header whitespace.
- IAM-SIGV4-002: alter host/body/date/service/region/token after signing; omit,
  duplicate or reorder authentication fields; no altered request authorizes.
- IAM-SIGV4-003: timestamp boundaries, scope date mismatch, inactive/deleted key,
  wrong/missing token, expiry and constant-time comparison path. Use fake clocks
  for boundary coverage and real signed client requests for integration.
- IAM-POLICY-001: implicit deny, allow union, explicit deny dominance, action
  case, exact resource/account match and the supported wildcard forms.
- IAM-POLICY-002: duplicate/unknown keys, unsupported conditions/NotAction/
  NotResource/variables/principals and invalid JSON reject the entire policy.
  Existing policies remain unchanged. Empty and multi-statement forms are covered.
- IAM-ID-001: name/path/ARN validation, case-insensitive name uniqueness, stable
  IDs across reads and new IDs after recreation. Direct-user trust uses the ID.

## 5. Component tests (T2)

IAM-USER-001 covers user/inline-policy create/read/list/delete, URL-encoded policy
round trips, duplicate create, missing entities, cleanup conflicts and omitted
UserName rules. IAM-KEY-001 covers secret returned once, two-key cap, list without
secrets, status changes, rotation and missing-key responses.

IAM-PAGE-001 covers first/next/final pages, bounds, PathPrefix, corrupt/foreign/
wrong-action/wrong-filter markers and mutation between pages. IAM-ATOMIC-001
races quota allocations, deletion, key disable and policy replacement with
requests. It verifies no stale authorization commits, no over-allocation and no
partial state on cancellation/randomness/audit failure.

IAM-ROLE-001 covers role create/get/list/delete, every supported create field,
trust replacement, inline role-policy put/get/list/delete, URL-encoded policy
round trips, duplicates/missing entities and cleanup conflicts.
STS-TRUST-001 covers direct-user trust without identity allow, account-root
delegation with/without identity allow, explicit identity/trust deny, matching/
missing ExternalId, deleted/recreated user binding and rejected cross-account/
federated/service/session principals. STS-SESSION-001 covers duration min/default/
max, key/token binding, expiry, live role-policy changes, prohibited role chaining
and role delete/recreate. STS-IDENTITY-001 covers user and assumed-role output,
explicit GetCallerIdentity deny with valid credentials, and invalid credentials.

## 6. Native BSD integration (T3)

M1-NATIVE-001 builds and executes Go unit/component/SDK suites and the TLS process on
patched FreeBSD 15.1/OpenBSD 7.9 amd64. Capture `freebsd-version -ku` or `uname -a`
plus OpenBSD `syspatch -l`, Go version/archive hash, candidate SHA and logs.
TLS CA rejection, owner-only bootstrap files, shutdown and reset run natively.
FreeBSD arm64 is a cross-build target only until an execution environment exists.
No bhyve/storage/network HA hardware is required for this slice. CLI installers
run on their supported Linux/macOS host; native BSD acceptance uses Go SDK calls.
If a host CLI targets a BSD VM, use an isolated loopback-only SSH forward with
explicit configured TLS/signing authority, preserve the signed Host value, and
record that topology rather than pretending the CLI runs natively on BSD.

## 7. API conformance (T4)

M1-QUERY-001 exercises every operation through an official client and raw signed
GET/POST fixtures, all supported fields/defaults, empty results and XML namespaces.
M1-QUERY-002 covers mixed sources, unknown/duplicate fields, malformed percent
encoding, invalid version/action, method/path rejection and oversized inputs.
M1-ERROR-001 records HTTP status, Query code/type, required XML fields, SDK error
decoding and request-ID correlation for successful and rejected calls.

Compare safe reference cases at E4 before claiming C1/C2. Required reference
observations include policy-return encoding, omitted UserName under sessions,
direct-user/account-root trust, access-key status, session duration/expiry,
GetCallerIdentity denial exception, and authentication/error ordering. Normalize
generated IDs/times by relationships and formats, not by removing their fields.
Validate actual secrets/tokens only in memory and keep them out of artifacts.

## 8. Client workflows (T5)

M1-CLIENT-001 runs PRD workflow A and M1-CLIENT-002 workflow B through both
pinned AWS CLI and Go SDK, with explicit endpoint/region/CA/static credentials.
Disable ambient profile, instance metadata and unrelated credential discovery;
block non-allowlisted network egress. No custom provider, unsigned transport or
authorization skip may be used to make a supported case pass. Capture CLI/SDK
versions and normalized outcomes, not raw debug logs containing credentials.

Terraform plan/apply/destroy is not an M1 acceptance gate in this proposal. A
Terraform scope change must add separate stable IDs and the extra provider call,
tag, update, read and cleanup contract before implementing those operations.

## 9. System tests (T6)

The two process-local identity workflows are the only M1 E2E scenarios. Shared
signing/principal contracts are exercised by both listeners. Multi-node control
plane, infrastructure provisioning, edge HA and Console dogfood remain later
milestone gates, so their absence cannot be reported as a passing test.

## 10. Failure and recovery (T7)

M1-AUDIT-001 injects full/failed audit output, panic, denied requests and parser
errors; assert redaction and fail-closed mutation handling. M1-LIMIT-001 sends
slow/oversized requests, concurrent allocations and expired-session churn; assert
bounded memory/handlers and quota behavior. IAM-ATOMIC-001 drops the connection
before/after commit; verify unknown-outcome recovery and no secret re-disclosure.

## 11. Upgrade and rollback (T8)

M1-RESET-001 kills/restarts/upgrades/rolls back the process: old keys/tokens are
invalid, previous users/roles are absent, and only the new bootstrap environment
exists. Test invalid config/permissions without an open listener. No state
migration or rolling upgrade is claimed for an ephemeral single-process release.

## 12. Performance and regression (T9)

M1-PERF-001 measures the PRD 10,000-request/32-client workload on the recorded
native FreeBSD VM, including TLS/audit, p50/p95/p99/RSS and error counts. Save raw
aggregate samples and parameters. Run after warmup without CI co-tenancy claims.
Failure requires a design/budget review or fix, not a silent threshold change.
Go fuzz targets cover canonicalization, Query parsing, policy grammar, ARN/marker
handling and XML escaping. PR gate uses the seed corpus and a bounded 30-second
run per changed parser; release validation uses ten minutes per target in a
recorded environment. Crashes become minimized regression inputs with test IDs.

## 13. Security cases

IAM-ISOLATION-001 substitutes foreign account IDs, key IDs, role ARNs and markers
between two independent fixture environments. Combine with token swapping,
deleted/recreated trust, unknown policy-key rejection and concurrent privilege
revocation. No security-critical failure is eligible for an acceptance waiver.
M1-AUDIT-001 scans output/artifacts for generated canary secrets and tokens;
Gitleaks alone is insufficient to prove runtime redaction.

## 14. Fixtures and lifecycle

Generate credentials, CA material, names and IDs per run. Use a tracked schema
with no tracked secrets, owner-only temporary directories, and deterministic
clock/random injection only in unit/component tests. Conformance uses real
randomness and HTTPS. Cleanup runs in a finalizer and reports residual objects.
Reference evidence records normalized redacted facts with provenance; no raw
credential responses or signing headers are saved.

## 15. AWS reference safety and cost

E4 is manual, approved and separate from PR CI. Before its first run, the
maintainer supplies a disposable account/profile, exact account-ID allowlist,
least-privilege scoped role, bounded run duration/resource counts, budget alert
and cleanup owner. Budgets are alerts, not hard spend caps; operation allowlists
and IAM permissions exclude compute/storage purchases and unrelated services.
Allow only the chosen IAM/STS scenarios on run-prefixed resources (account-wide
GetCallerIdentity exempt from prefix). Never mutate root credentials or existing
identities. Secrets stay in the local credential mechanism, not GitHub PR inputs.

Use maximum ten users, ten roles, two keys per test user and 30 minutes per run,
with before/after inventory and cleanup verification. Trust-policy tests may need
additional narrowly scoped test-role grants, reviewed before execution. No live
AWS call is authorized merely by merging this document. Stop if identity/account
checks or cleanup fail. No reference account is required to start implementation.

## 16. Gaps and differences

Process-local state, stricter unsupported-field/policy rejection, restricted
transport, single account/region, local quota caps and role-session invalidation
on role deletion are deliberate developer limits. Pin/unlock CLI artifacts and
finish transitive/vulnerability/license review before harness execution. Exact
wire errors and deployed AWS behavior remain unobserved until the E4 gate.
Do not report those gaps as existing compatibility or production safety.

## 17. Release gate

Before C0: T0 checks, M1-QUERY-001/002, IAM-SIGV4-001/002/003 and M1-ERROR-001
pass for the implemented operation slice, with independently signed inputs.
Before C1: each claimed operation's T1/T2/T4 positive/negative cases, policy,
identity, token, atomicity and redaction families pass; required E4 observations
have reviewed provenance and recorded differences. Before C2: both CLI/SDK
workflows, native BSD suite, reset, security, fuzz and measured performance gates
also pass on the exact candidate revision. C3/C4 remain unclaimed.

Publish a report linking every PRD requirement and operation/field to results,
candidate SHA and supported client versions. Required CI/status gates must be
added with the implementation and verified before declaring completion; this
document does not claim they already exist. The maintainer reviews the release
candidate and unresolved evidence. M0's foundation tests cannot substitute for
any product gate above.
