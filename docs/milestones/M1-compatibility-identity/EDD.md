# EDD — M1 compatibility spine and identity

Status: Approved, 2026-10-01; adopted by [design PR #4](https://github.com/gonz0w/bsdcloud-core/pull/4). Owner: @gonz0w.
[PRD](PRD.md), [TDD](TDD.md), [research](../../research/M1-compatibility-identity/manifest.md),
[ADR-0001](../../adr/0001-m1-developer-identity-slice.md).

## 1. Summary

Implement a small Go developer process with shared signing, account-scoped
identity state and authorization, plus two explicit Query endpoint adapters.
The operation/field/policy contract is [operation-scope.md](operation-scope.md).
Architecture was approved in design PR #4. Implementation proceeds through the signed, maintainer-reviewed sequence in the milestone README.

## 2. Constraints

Use Go 1.27.1 standard library only for runtime. No database, queue, secret
daemon, Linux assumption, public bootstrap endpoint or generic service plugin
framework. M1 is single process/account with ephemeral state. Later services
reuse stable principal/action/resource concepts, not a claim that this memory
backend satisfies M2 persistence or multi-node coordination.

## 3. Architecture

```mermaid
flowchart LR
  C[CLI or SDK] --> I[IAM TLS listener]
  C --> S[STS TLS listener]
  I --> V[Raw request and SigV4 verification]
  S --> V
  V --> Q[Bounded Query decode]
  Q --> A[Authorization and atomic identity operation]
  A --> M[Account-scoped memory state]
  A --> L[Redacted audit sink]
  A --> X[Modeled XML response]
```

## 4. Components and boundaries

The developer entry point owns validated configuration, TLS listeners and
shutdown. Signing owns canonicalization and credential lookup; it never chooses
the service from the caller's scope. Query adapters own operation field
validation/XML serialization. Identity owns users, keys, roles, policies and
sessions; it rechecks authorization at the mutation boundary. Policy evaluation
is pure and returns deny/allow reasons without exposing documents to logs.

Use narrow internal packages as these responsibilities become necessary.
Do not add an RPC layer or public Admin API in this slice. The Conformance
repository uses only supported endpoints and offline fixture setup; it must not
assert results by reading internal state. The Console never accesses this store.

## 5. API mapping and request sequence

Listener configuration selects `iam` or `sts`, expected host/port and signing
region `us-east-1`. Preserve the raw target, header values and body bytes for
signature verification. Use bounded reads/timeouts before allocating or parsing.
Verify the host and scope, require host/date and session token when applicable
in SignedHeaders, canonicalize using SigV4 byte rules, and compare signatures
with constant-time primitives. Hash the exact POST bytes, not re-encoded fields.

Accept only header HMAC SigV4. Do not reuse S3 path/unsigned-payload rules. Do not
use form URL encoding for canonical query spaces (`%20`, not `+`). Test repeated
query keys, encoded slash/percent, header whitespace and header order against
independent official signer output. Reject ambiguous duplicate routing/auth
headers/fields, non-root paths, unsupported methods and mixed query/body fields
under the documented restricted transport policy.

After authentication, decode form fields once, check the exact field whitelist
and model constraints, derive the account/action/resource, then execute the
authorized operation. GetCallerIdentity skips action authorization only after
credential validation. XML comes from `encoding/xml`, never raw interpolation.
Unexpected failures produce a bounded generic error and redacted audit event.
Proxy deployment is outside M1; forwarded host/auth headers are not trusted.

## 6. Internal contracts

Pass a verified context containing configured account, stable principal ID,
principal kind, session/role binding, signing scope and request ID. The caller
cannot fill these from form parameters. Inject clock and random source for
deterministic tests; production paths require `crypto/rand` and UTC wall time.
Authorization receives a modeled action and server-resolved resource ARN.
Credential records expose only what signing needs and never enter general logs.

## 7. State, concurrency and idempotency

One account-scoped memory store owns user/role ID maps, normalized name indexes,
key-to-principal lookup, validated policy text/AST, and session-key records.
Hold a bounded operation lock across credential-status revalidation,
authorization, quota/conflict checks, audit admission and mutation. This prevents
check/use races such as a concurrent key disable or policy replacement. Return
copies to serialization and release the lock before network writes.

Create/put/delete operations commit atomically. A malformed policy preserves the
old policy. Randomness/audit failure commits nothing. Cancellation before commit
aborts; cancellation or network loss after commit may leave a successful change
whose response was lost. Do not silently roll back or invent ClientToken support.
A lost CreateAccessKey response consumes a key slot; cleanup/rotation uses list
and delete, and the secret cannot be retrieved later.

There are no jobs/leases/reconciliation loops for these synchronous operations.
Expired sessions are rejected by the clock on every lookup and reclaimed with a
bounded sweep. Repeated session names create distinct session credentials;
expiration/limits, not a shared display name, identify their validity.

## 8. Storage and bootstrap

No mutated identity state is persisted. Startup creates a fresh account and
bootstrap administrative IAM user, loads/generates an operator-only temporary
credential bundle and installs a narrow documented bootstrap policy. Ordinary
API requests use the same authorization path, including the bootstrap user.
The bundle is not a reusable production datastore; restarting changes its key.

Operator files use owner-only directories and mode 0600, reject unsafe ownership,
symlinks and group/world access, and never default to tracked project paths.
Test certificates/credentials are generated per run in ignored temporary paths.
Do not accept secrets as command-line arguments or put them in checked-in
configuration. Disable core dumps in the documented launcher; raw signing keys
remain in process memory because verification requires them. Go cannot promise
perfect memory zeroization; privileged host/process compromise is out of scope.

Store a digest of the random session token and constant-time verify its binding
to the session key; retain the secret signing key in memory. A token carries no
caller-trusted authorization claims. Future durable storage/key encryption and
multi-node token behavior require M2's threat model and migration design.

## 9. Security and threat model

Threats covered: unsigned/tampered requests, header/query ambiguity, token
substitution, deleted/recreated principals, cross-account identifiers, privilege
expansion through unknown policy constructs, quota bypass races and oversized
requests. Unknown constructs reject the whole policy before storage. Resolve
direct user trust to immutable IDs; compare action/resource/account explicitly.
Role permissions are evaluated from current state, not from client token claims.

Default to loopback, require TLS and explicit CA trust. Reject non-loopback bind
configuration in M1. TLS material/health are isolated from credential-bearing
request logs. Enforce request deadlines, connection/header limits, a bounded
handler pool and resource caps. SigV4 timestamp tolerance permits replay within
the accepted window; M1 does not claim nonce-based replay prevention. Later
public exposure needs an edge/rate-limit/abuse design, not an extra bind flag.

## 10. Failures and recovery

Reject absent/inactive keys, invalid tokens and expired sessions before action
execution. Deleting a role invalidates its local sessions; recreate never reuses
its ID. Refuse mutations if audit cannot accept the redacted event. A response
failure after a successful mutation is reported as an unknown client outcome;
follow-up reads are the recovery mechanism. Process failure loses all state.
Restart resets the environment and invalidates every previous credential.

Audit acceptance and mutation cannot be crash-atomic without durable storage.
Use ordered attempt/result events and explicitly report unknown outcomes on
incomplete pairs. Do not claim a durable, complete production audit trail.

## 11. Observability

Bounded structured audit records use the PRD field list, with success/failure and
request ID. Metrics/counters cover action totals, rejection categories, latency,
live identities/sessions and quota denials. Loopback health reports configuration
and readiness without resource lists or credentials. Redaction is tested on
success, panic, parser failure, token failure and cancellation paths.

## 12. Deployment and topology

E0 local developer runs and E1/E2 patched BSD VMs only. FreeBSD is the control
plane target; OpenBSD validates portability of shared protocol/identity code.
Cross-build FreeBSD amd64/arm64 and OpenBSD amd64; execute native tests on the
two amd64 VM targets. Record exact kernel/userland patch levels and Go archive
checksums in the candidate evidence. M0 VM shell smoke is not this evidence.

## 13. Upgrade and rollback

With no persisted state or mixed-version deployment, stop/start the selected
binary and recreate fixtures. Old keys must fail after restart. Rollback also
resets state; it cannot recover identities. Version the configuration contract
and refuse unknown fields. A future persistent backend must not quietly change
this contract or become approved by an interface added in M1.

## 14. Budgets

Use the PRD caps; request read-header/body/write timeouts start at 5/10/10 seconds,
idle timeout 30 seconds. Reject quota contention atomically. Measure the PRD
latency/RSS targets on the recorded FreeBSD VM, with bounded session cleanup and
audit output. These choices are developer defaults, not availability promises.

## 15. Alternatives

Full model generation broadens unsupported surface/tooling; propose hand-written
typed Query adapters for 23 operations with model-driven contract checks.
Embedding the AWS SDK as server runtime introduces an unnecessary client
dependency; use it as an independent conformance oracle instead. A JSON snapshot
store creates durable-secret/migration obligations before M2. Deploying the full
PostgreSQL/NATS/OpenBao baseline now expands M1 beyond its identity contract.

## 16. Runbooks

Implementation must add: isolated bootstrap/TLS/profile setup; credential
rotation and lost-response cleanup; key/policy/role teardown order; audit failure
handling; expiry/quota diagnostics; restart/reset/rollback; temporary-data removal;
and native patched-VM validation. Every command must be demonstrated before
documentation describes it as available.

## 17. Follow-ups

Source research supplies expected behavior; wire error ordering, scope handling
and token/role deletion differences require the TDD comparisons. CLI artifact
pinning and conformance tool transitive/license/vulnerability review precede
client execution. M2 supplies durable encrypted identity state, public bootstrap
and distributed authorization consistency. Terraform scope needs additional
provider call/tag/cleanup coverage if selected by the maintainer.
