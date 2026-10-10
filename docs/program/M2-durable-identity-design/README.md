# M2 first slice — durable identity and bootstrap

Status: Draft for maintainer review, 2026-10-10. Owner: @gonz0w.

This is a proposed limited M2 entry package, prepared after research PR #70.
It is stored under `program/` while entry and design approval are pending.
No M2 product implementation or release claim is authorized by its creation.

- [PRD: operator outcomes and scope](PRD.md)
- [EDD: proposed runtime, state and recovery contracts](EDD.md)
- [TDD: requirement traceability and acceptance gates](TDD.md)
- [Research and pinned source evidence](../M2-durable-identity-research.md)
- [Proposed entry decision](../../adr/0002-m2-limited-entry.md)
- [Proposed storage/commit decision](../../adr/0003-m2-durable-identity-transactions.md)
- [Proposed key custody decision](../../adr/0004-m2-local-key-custody.md)

## Decision requested in review

Approve a single-account, loopback-only durable lab runtime with PostgreSQL,
a reviewed pgx driver and **unattended restart using an owner-restricted local
key file**, as selected by the maintainer on 2026-10-10. Preserve the ephemeral
`aervium-dev` command and its reset contract. Adopt the proposed commit/audit,
restore/revocation and bounded implementation sequence together, rather than
approving persistence without its recovery obligations.

This package does not close M1. M1 personal testing has no specific result on
record; AWS work remains fully deferred and native AMD64 measured performance
is independently deferred. Existing M1 release, native/client, final-fuzz and
compatibility issues remain open. The entry ADR proposes allowing this bounded
M2 implementation in parallel with those acceptance items, without waiving them.
The maintainer must explicitly approve that disposition along with the design.

## Admission and implementation order after approval

1. Record the approving PR/revision and promote this package to the active
   milestone location. Resolve review comments; do not infer approval from CI.
2. Complete dependency admission: selected Go driver module graph/checksums,
   all licenses/advisories, exact native PostgreSQL build/package options and
   provenance, BSD service accounts/paths and removal procedure. PostgreSQL
   18.6/pgx v5.11.0 are candidate pins, not a completed deployment review.
3. Implement and test the isolated key-file/envelope and bounded offline
   provisioning contracts before exposing the durable listeners.
4. Add transactions and durable audit admission, then reuse the existing public
   IAM/STS adapters with durable backend conformance and concurrency tests.
5. Add restart, backup/restore, key rotation and migration operator workflows.
6. Run one exact-candidate local/native/client qualification checkpoint and
   publish achieved C0 evidence. Do not convert historical M1 evidence into
   qualification of the new runtime.

Each step is a signed PR left open for @gonz0w. Dependency/runtime admission is
a prerequisite to introducing its product code. No NATS, OpenBao, jobs, agents,
Admin HTTP API, public exposure or additional AWS service is approved here.

## Review blockers and boundaries

Dependency admission and the implementation's exact schema/envelope/config
version manifest must be reviewed before their first use; the EDD defines the
logical contract and prevents unreviewed formats being written. Proposed lab
resource/recovery bounds need maintainer acceptance and measurement. M1 personal
testing and the two deferred environments remain separate manual/acceptance
items. No AWS setup or new performance machine is requested for this design PR.
