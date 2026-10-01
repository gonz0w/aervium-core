# PRD — M1 compatibility spine and identity

Status: Approved by [design PR #4](https://github.com/gonz0w/bsdcloud-core/pull/4). Milestone: M1. Owner: @gonz0w. Date: 2026-10-01.
Related [EDD](EDD.md), [Test Design](TDD.md), [research](../../research/M1-compatibility-identity/manifest.md).

## 1. Problem and user outcome

A developer must be able to authenticate with ordinary AWS clients, create a
user and access key, enforce a narrow inline policy, assume a trusted role, and
observe the resulting session identity. Later services must reuse the verified
principal and authorization contracts. The first build proves these boundaries
without introducing the durable control plane scheduled for M2.

## 2. Personas and workflows

The local operator starts an isolated developer environment with generated
bootstrap credentials and a trusted test CA. A developer uses an AWS CLI profile
or SDK client with explicit IAM/STS endpoints. The conformance runner creates
disposable identities, exercises allow/deny and session expiry, cleans up, and
emits a redacted report tied to the candidate commit.

## 3. AWS compatibility scope

[operation-scope.md](operation-scope.md) is the exhaustive request/response field
contract for 21 IAM and two STS operations. API versions are `2010-05-08` and
`2011-06-15`. Target C1 for listed operations and C2 for the two workflows below;
actual support remains unclaimed until the TDD gates pass.

Workflow A: bootstrap administrator creates a user, attaches an inline policy,
creates a key, verifies identity and allowed reads, proves a denied mutation,
rotates/deactivates the key, and removes the policies/keys/user.

Workflow B: create a role and permissions policy, set user/account trust, assume
it with a user key, use the returned token for identity and an allowed IAM read,
prove a denied action and expiry, then delete the policy/role. Role chaining is
excluded. Each workflow must run through CLI and the official Go SDK.

## 4. Functional requirements

| ID | Required outcome |
|---|---|
| PRD-M1-001 | Route IAM/STS independently; accept supported signed GET/POST Query requests and emit modeled XML success/error envelopes and request IDs. |
| PRD-M1-002 | Verify header-based HMAC SigV4 against raw request bytes, configured signing scopes, active keys and valid session tokens; reject tampering and stale requests. |
| PRD-M1-003 | Implement listed user/key/policy operations, one-time secret disclosure, key status, conflict checks, validation and bounded pagination. |
| PRD-M1-004 | Evaluate the documented policy subset with implicit deny and explicit deny precedence; reject unsupported policy constructs before storing them. |
| PRD-M1-005 | Implement listed role/session operations, both supported trust paths, duration bounds, token binding and authenticated caller identity. |
| PRD-M1-006 | Enforce configured account ownership on every lookup, principal/resource match and pagination token; distinguish stable IDs from mutable/display names. |
| PRD-M1-007 | Bound request size, concurrency, resource counts and sessions; preserve atomicity under errors, cancellation and competing writes. |
| PRD-M1-008 | Emit redacted structured audit/health information with request correlation; audit failure prevents a mutation from succeeding. |
| PRD-M1-009 | Reset all process-local credentials and resources on restart; make this limitation visible at startup and in operator documentation. |
| PRD-M1-010 | Run pinned CLI/SDK workflows and native FreeBSD/OpenBSD tests against the exact candidate revision, with an explicit compatibility report. |

## 5. Non-functional requirements

These are proposed developer budgets, not AWS limits or production SLAs: 100
users, 100 roles, two access keys per user, ten inline policies per identity,
1,000 live sessions, 1 MiB request body, 16 KiB headers, 64 concurrent handlers,
and 64 policy statements. Enforce applicable AWS input/aggregate policy limits
as well; a tighter local cap must be reported as a compatibility difference.

On a documented two-vCPU, 2 GiB native FreeBSD VM with 100 identities and 32
concurrent clients, target p95 under 50 ms and RSS under 128 MiB for 10,000 local
identity/read requests after warmup. Report failures rather than inferring
performance from cross-builds. TLS and log costs are included; no HA promise.

## 6. Non-goals

Managed policies, groups, permission boundaries, organization policies, federation,
MFA, role chaining, service-linked roles, instance profiles, tags/ABAC, SigV4a,
query presigning, S3 signing variants, credential persistence, multi-node HA,
account creation, region/AZ provisioning, infrastructure jobs and a Console.
Unsupported features fail explicitly. Terraform C3 is deferred in this proposal.

## 7. Dependencies

M0 governance and CI are adopted. Propose Go 1.27.1 and its standard library for
the server, without third-party runtime dependencies. SDK/CLI are conformance
tools in the separate repository. [ADR-0001](../../adr/0001-m1-developer-identity-slice.md)
explains the boundary. No PostgreSQL/NATS/OpenBao deployment is needed for M1.

## 8. Operator experience

Default listeners bind to loopback using separate TLS endpoints. Bootstrap is
an offline, operator-controlled action, not an unauthenticated public endpoint.
Credentials are written only to an owner-only temporary profile/bundle; never
printed into CI logs. CLI/SDK configuration names the endpoint, signing region
and CA. Operators see a prominent process-local-state warning and cleanup steps.
Non-loopback exposure and production use require a revised design.

## 9. Clients and reference versions

AWS CLI 2.37.7; SDK IAM v1.64.1 and STS v1.51.1 with root v1.47.1 and Smithy
v1.28.1. The [manifest](../../research/M1-compatibility-identity/manifest.md) records
source commits; [module checksums](../../research/M1-compatibility-identity/module-checksums.json)
are verified. CLI installer digest and harness transitive lock must be captured
before execution. Provider v6.67.0 is research-only, with no tool acceptance claim.

## 10. Telemetry and audit

Record UTC time, request ID, action, configured account, stable principal/resource
IDs, result/error category and latency. Never record secret keys, tokens,
Authorization headers, raw bodies or policy documents. Restrict audit files;
bounded counters and health contain no credentials. Audit durability/retention
across host failure belong to M2.

## 11. Acceptance

Meet [TDD release gates](TDD.md#17-release-gate), publish field-level achieved
compatibility and intentional differences, and provide reproducible setup and
cleanup. M1 completion requires a maintainer-reviewed candidate with no waived
authentication/authorization/token-isolation failures. A protocol-only first PR
is progress toward M1, not completion of M1.

## 12. Open questions

Maintainer scope choice: accept this developer slice or require Terraform IAM
workflows in M1. The latter needs additional operation/tag/provider-probe design.
Reference error spelling/order and key/session revocation observations are TDD
evidence items before compatibility claims. Persistent secrets and bootstrap
integration will receive their own M2 design.
