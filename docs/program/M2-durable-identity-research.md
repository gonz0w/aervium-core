# M2 durable identity and bootstrap — initial research

Date: 2026-10-10. Owner: @gonz0w. Status: Planning evidence, pending review.

This note supports the [M2 planning brief](M2-planning-brief.md). It does not
activate M2, approve a dependency or replace the required PRD/EDD/TDD and ADRs.
M1 acceptance remains open. No personal testing result is inferred from a PR
merge or an ambiguous completion message. AWS work and native AMD64 performance
remain deferred under their separate maintainer decisions.

## Question and proposed first boundary

How can one deliberately provisioned local control plane retain identities
through restart without weakening signing, authorization, secret handling or
audit? Research the single-account FreeBSD control-plane topology first.
OpenBSD remains the planned edge/agent target; database support on OpenBSD does
not decide which role hosts state. HA, agents, infrastructure jobs and new AWS
operations remain later design work.

Preserve `aervium-dev` as the existing ephemeral M1 environment. A durable
runtime needs an explicit provisioning path, independent state/key ownership
and no automatic import of temporary bundles or developer credentials. These
are recommendations for design review, not new commands or public APIs.

## Candidate artifacts checked

The adjacent [source receipt](M2-durable-identity-source-artifacts.json) records
exact Git commits/blob IDs, byte counts and SHA-256 values. These are research
pins, not product dependency locks.

| Candidate | Evidence obtained | Admission still needed |
| --- | --- | --- |
| PostgreSQL 18.6 | Retrieved source archive; computed digest/size match the publisher checksum and pinned FreeBSD port distinfo; hashed `COPYRIGHT` | Exact BSD package/build options, full dependency/license/advisory graph, installation/removal and native runtime evidence |
| pgx v5.11.0 | Tag resolves to `5e583fa7aabfa88b796292f849fc9d7d75ac159d`; verified Git blob hashes for `go.mod`, license, README and changelog | Full selected module lock, transitive licenses/advisories, API choice and native interoperability |
| FreeBSD ports metadata | Commit `60c44ec8a907bb79b51fc6efb48ea2b7ed4c5d1e`; server/client/shared Makefiles and distinfo verified | Complete ports framework, patches, package provenance and effective options; these four files are not a reproducible build manifest |

PostgreSQL's [version policy](https://www.postgresql.org/support/versioning/)
lists 18.6 as the current 18 minor at research time and major 18 supported until
2030-11-14. Refresh before adoption. Its upstream
[license](https://www.postgresql.org/about/licence/) is SPDX `PostgreSQL`; pgx's
[pinned license](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/LICENSE)
is MIT. This does not complete the project's dependency/license review.

The [18.6 release notes](https://www.postgresql.org/docs/18/release-18-6.html)
include security fixes and migration caveats; 18.5 was not released. The
[security index](https://www.postgresql.org/support/security/) is a separate
admission input. No claim of a clean complete deployment advisory scan is made.
The source checksum comparison establishes byte agreement, not a verified
publisher signature or safe runtime configuration. No upstream code was built,
installed or executed during this research.

The [pgx release](https://github.com/jackc/pgx/releases/tag/v5.11.0) and pinned
`go.mod` require Go 1.25 or newer. The module lists six direct requirements,
including test dependencies; that count is not a runtime dependency inventory.
Current Aervium Go 1.27.2 exceeds the declared minimum, which alone does not
establish compatibility. Evaluate direct pgx use versus its `database/sql`
adapter in the EDD; do not add an ORM or write a PostgreSQL protocol client
merely to avoid a reviewed driver.

## Findings that constrain the design

### Signing secrets and key custody

At [Core `02486dc`](https://github.com/gonz0w/aervium-core/tree/02486dc67cbed86a03a06ad51e5c39b4360da63e),
`internal/identity/store.go` returns the access-key or session signing secret to
`internal/sigv4/verify.go`. Verification derives HMAC keys from that secret.
The session bearer token has a stored hash, but the session signing secret is
separate. Replacing signing secrets with password hashes cannot preserve this
implementation's supported SigV4 requests.

PostgreSQL's [encryption documentation](https://www.postgresql.org/docs/18/encryption-options.html)
distinguishes database login hashes, encrypted columns and disk encryption.
With server-side `pgcrypto`, keys and plaintext are available to the database
server during use. Mounted encrypted storage also exposes data to its host.
Therefore the proposed design should encrypt signing secrets before database
storage, keeping the wrapping key outside database state and ordinary database
backups. This is an inference for Aervium's threat model, not an upstream claim
that one encryption method protects against every compromise.

| Custody alternative to review | Operational consequence | Threat boundary to state |
| --- | --- | --- |
| Operator supplies an independently protected key at startup | A crash/reboot requires an operator unlock before credential operations resume | Database or backup disclosure alone should not disclose signing secrets; process/host compromise can |
| Owner-restricted key file on the control-plane host | Unattended restart is possible | Same-host disk/root compromise can obtain ciphertext and key; permissions do not create an independent failure domain |
| Separate OpenBao service | Adds authentication, seal, availability and recovery dependencies | Must show bootstrap/unseal ownership and avoid depending on the same Aervium identity service it protects |

OpenBao's [seal documentation](https://openbao.org/docs/concepts/seal/) describes
sealed startup and the external dependency introduced by auto-unseal. Recovery
keys do not replace an unavailable auto-unseal mechanism. It remains a baseline
candidate where required, without an adopted version or demonstrated BSD
deployment. No cloud KMS or AWS account setup is part of this choice.

Resolve custody before implementation. Specify authenticated encryption,
record/environment binding, nonce handling, key versions, rotation interruption,
backup key retention and behavior on missing/wrong keys. Fail closed without
replacing state or creating new bootstrap credentials. Never describe either
local option as protection from a privileged compromise of the running host.

### Authorization, database commit and audit

The current store serializes changes under a process mutex, revalidates the
credential binding, and can undo an in-memory change if result audit fails.
A database transaction is a different boundary. Authentication at ingress
must not become authorization to commit after another transaction revokes a
key, changes a policy or deletes/recreates a principal.

PostgreSQL [Read Committed](https://www.postgresql.org/docs/18/transaction-iso.html)
uses statement snapshots; successive reads in one transaction can differ.
Serializable transactions can abort and require retries. Neither setting by
itself defines Aervium's revocation order or safe retry semantics. The EDD must
identify the complete authorization/quota/resource read set, protected write
set, serialization point and bounded retry behavior. Test simultaneous
revocation, policy changes, quota allocation and entity recreation explicitly.

Proposed design question: store a redacted committed-mutation audit record in
the same database transaction as the mutation, then export it to an independent
audit sink with observable backlog and duplicate handling. This would change
M1's file-sink admission semantics and needs explicit PRD/EDD/TDD review. It
does not make two independent durable stores atomic or prove tamper resistance.
Specify rejected/read-only request auditing, export outage limits and recovery
before adopting it; retain the existing M1 audit behavior in the developer mode.

Do not treat a lost connection during commit as evidence of rollback. A key or
session might exist even if its one-time secret response was lost. Define the
operator's reconciliation/revocation workflow and prohibit blind automatic
retries that allocate another secret or silently expand the AWS API contract.

### Restart, restore and durable acknowledgements

The PostgreSQL [WAL settings](https://www.postgresql.org/docs/18/runtime-config-wal.html)
document that disabling `fsync` risks corruption and asynchronous commit can
lose recently acknowledged transactions after a crash. The proposed durable
runtime must verify its effective durability settings and storage flush
assumptions. Retain safe flush settings in correctness experiments; do not
trade away acknowledged state to meet an unapproved timing budget. Process kill
testing does not prove physical power-loss behavior.

Identity survival also requires decisions about the endpoint's trust material,
bootstrap authority, principal/generation bindings, session expiry, pagination
cursor authentication and revocation across restore. A restored old backup can
resurrect previously revoked credentials. Define backup age, recovery authority,
credential/session invalidation and the trust-reset procedure before promising
transparent recovery. A database snapshot alone is not an identity recovery plan.

## Alternatives and recommendation for the next design review

Evaluate PostgreSQL with a reviewed pgx interface first because it matches the
architecture baseline and provides transactions and recovery facilities. The
[supported-platform documentation](https://www.postgresql.org/docs/18/supported-platforms.html)
lists FreeBSD and OpenBSD; this is upstream portability evidence, not execution
on Aervium's exact guests. Existing M1 native evidence has no PostgreSQL server
or driver workload and cannot qualify this new dependency.

A local standard-library snapshot/journal could reduce installed dependencies,
but would require designing and proving transaction, recovery, migration and
concurrency semantics ourselves. An embedded database would introduce a
different dependency and native/build review. Record the storage choice in an
ADR after the workload and recovery contract are concrete. Defer NATS until
durable job/event delivery requires a broker; storage approval does not approve
every component named in the baseline.

Before active PRD/EDD/TDD approval, resolve these review items:

1. Explicit M2 entry disposition while M1 release gates remain open, including
   a specific personal-testing result if supplied. Keep deferred gates visible.
2. Initial native topology and bounded resource/scale/recovery budgets. Existing
   AMD64 performance thresholds are not newly measured persistence budgets.
3. Custody/unlock choice, operator backup responsibilities, compromise boundary
   and credential/session behavior on restart and restore.
4. Exact transaction/audit/unknown-outcome contract and supported IAM/STS scope.
5. Complete dependency locks, licenses/advisories, BSD installation/removal and
   pinned artifact provenance before any runtime adoption.
6. Native test plan for initial provisioning, restart/crash, concurrent
   revocation, wrong/missing keys, interrupted rotation, backup/restore and
   forward migration/incompatible rollback. Define cleanup and private evidence.

These are proposed evidence scenarios, not implemented tests or approved APIs.
Use local QEMU for eligible BSD correctness work when the package is approved;
emulated timing still cannot satisfy native AMD64 performance acceptance.

## Verification of this research change

Run documentation/foundation, lint, secret and source-receipt consistency checks.
No product, dependency lock, workflow or fixture behavior changes. Full Go,
native, extended fuzz and real-AWS suites are unnecessary for this documentation
change. Persistence implementation will retain the existing risk-sensitive
verification policy once the design is approved.
