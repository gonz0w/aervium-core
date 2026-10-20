# PRD — M2 first slice: durable identity and bootstrap

Status: Approved, 2026-10-10. Owner: @gonz0w.
Related: [EDD](EDD.md), [TDD](TDD.md), [entry/review gate](README.md).

Approved by maintainer merge of [Core PR #72](https://github.com/gonz0w/aervium-core/pull/72), 2026-10-10, revision `403b93d408699615ad6d2064ff3969324b7b2a6f`.

## Problem and operator outcome

M1 proves a restricted IAM/STS developer surface but intentionally destroys
identity state on restart. This slice provides a separate local lab runtime
that retains that state and can be deliberately provisioned, backed up,
restored and upgraded. Unattended normal restart is required; the maintainer
selected an owner-restricted key file instead of manual unlock.

The operator provisions one environment, receives an owner-only bootstrap
profile, creates users/roles/keys/policies and sessions through the existing
public API, restarts the service, and verifies the same authorized identities.
An explicit offline recovery workflow restores a backup with fresh authority
and trust, without resurrecting old credentials. The developer command remains
ephemeral and existing developer credentials are not imported.

## Compatibility boundary and non-goals

Reuse precisely the 23 operations and fields in the
[approved M1 contract](../../milestones/M1-compatibility-identity/operation-scope.md).
Keep signing scopes, Query/XML/error validation, policy/trust grammar, quotas,
one-time secret disclosure and unsupported-field rejection. Durable restart
and restore behavior are explicitly documented local-runtime differences.
No new AWS action, parameter or public retry/idempotency token is introduced.

Single account, one writer service and local loopback TLS only. HA, customer
production exposure, account creation, Terraform acceptance, controllers,
infrastructure jobs, agents and Admin HTTP APIs are out of scope. NATS/OpenBao
are not dependencies of this slice. Achieved compatibility starts at C0;
M1 release/C1/C2 claims and deferred reference/performance gates remain separate.

## Functional requirements

| ID | Required operator/public outcome |
| --- | --- |
| PRD-M2-ID-001 | Explicit offline provisioning creates exactly one environment/bootstrap authority; startup cannot initialize, overwrite or import state implicitly. |
| PRD-M2-ID-002 | Normal restart retains users, roles, policies, active/inactive keys, stable identity/trust bindings, unexpired sessions and endpoint trust. |
| PRD-M2-ID-003 | Signing and TLS/cursor secrets are authenticated-encrypted in database state; unattended restart reads a separately owned key file with strict path, owner and permission checks. |
| PRD-M2-ID-004 | Revalidate credential generation/status/expiry, current policy/trust and quotas at the serialized database decision boundary; competing revocation/recreation cannot use stale authority. |
| PRD-M2-ID-005 | A mutation succeeds only after state and its redacted committed audit record are durable in one transaction. Rejections do not mutate identity state; export failures are visible and bounded. |
| PRD-M2-ID-006 | Crash/connection failure never produces a false rollback assurance or an automatic retry of non-idempotent credential allocation. Provide bounded operator reconciliation and public cleanup. |
| PRD-M2-ID-007 | Backups contain ciphertext/metadata and authenticated provenance, not the wrapping key or one-time plaintext profiles; restore is explicit, isolated and fail-closed. |
| PRD-M2-ID-008 | Restore invalidates all prior access keys, sessions, TLS trust and pagination markers before listeners resume, and yields a fresh owner-only bootstrap profile. |
| PRD-M2-ID-009 | Offline wrapping-key rotation is atomic or recoverable with both keys retained; missing/wrong keys fail closed. Retain keys needed for declared retained backups. |
| PRD-M2-ID-010 | Versioned schema/config/envelopes reject incompatible startup/migration/rollback; preserve the previous compatible backup and source metadata. |
| PRD-M2-ID-011 | Startup/readiness, dependency outage, audit backlog and shutdown are observable without credential-bearing diagnostics; secrets never enter arguments, ordinary environment variables, logs or public reports. |
| PRD-M2-ID-012 | Preserve M1 developer reset/security behavior and publish exact independent client/native evidence for the durable runtime before accepting this slice. |

## Limits and lab budgets

Retain M1 resource/input caps: 100 users, 100 roles, two keys/user, ten inline
policies/identity, 1,000 sessions, 64 handlers, 1 MiB request bodies, 16 KiB
headers and the existing policy/model bounds. Use one admitted state transaction
at a time and at most four database connections; waiting consumes no connection.
Dependency outage waits and API transaction attempts have a five-second wall
deadline; an ambiguous commit is still an unknown outcome, not timed rollback.

The initial correctness lab uses the existing four-vCPU/4096-MiB QEMU profile,
with database and Core on FreeBSD. Propose at most 128 MiB Core RSS and 512 MiB
PostgreSQL RSS at the capped fixture, reported separately. Record disk growth
and memory misses. TCG results are correctness/operability observations; native
performance acceptance and M1's p95 budget are not satisfied by this lab.
No new public latency/SLA claim is made by these bounds.

Before accepting the slice, demonstrate provision/normal restart within 60
seconds after dependencies are ready and backup/restore/rotation within five
minutes for the capped fixture on the recorded correctness profile. Operator
tools get explicit bounded cancellation/deadline behavior and retain failed
attempt evidence. Native performance measurement remains separately deferred.

## Audit and operator experience

The durable database audit record is the admission authority; a private file
export is an at-least-once copy. Exported records carry stable event IDs so
duplicates can be recognized. This intentionally differs from M1's file-sink
rollback contract, which remains unchanged in developer mode.

Propose a 10,000-record or 16-MiB unexported backlog cap, whichever is reached
first. Each admitted request reserves terminal audit capacity under the same
state lock; requests that cannot be audited fail closed without identity
mutation. Dependency/outage diagnostics remain owner-only and redacted.
No unbounded queue or silent deletion is permitted. The EDD/TDD define exporter
failure, capacity recovery and credential-loss reconciliation.

Operators must store the key file separately from database backups and retain
its required versions independently. Unattended restart assumes that file is
available and intact. Same-host root/process compromise can read the key and
live secrets; this deployment does not claim protection against that compromise.

## Acceptance and review decisions

All [TDD gates](TDD.md) apply to exact reviewed sources and dependencies.
The limited entry ADR, package and lab budgets were approved through PR #72.
Complete dependency admission before product use and measure the budgets before
acceptance. M1 personal testing has no specific recorded result; AWS work and
AMD64 performance remain deferred. Neither
this design nor future C0 implementation closes their acceptance issues.

## First-account operator refinement

The maintainer-approved [operator direction](operator-contract-v1.md) extends the
already trusted offline installer through first-account bootstrap, preserving
runtime SQL privileges and the non-root writer for normal start/status. It defines
exact one-time profile and redacted result formats plus explicit retained-failure
and cleanup ordering. Its [Test Design](operator-test-design-v1.md) separates
portable byte/model delivery from actual installer/SQL/crypto/native acceptance.
No runnable command, credential or native qualification is established by design.
