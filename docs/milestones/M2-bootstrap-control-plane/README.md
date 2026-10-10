# M2 first slice — durable identity and bootstrap

Status: Approved, 2026-10-10. Owner: @gonz0w.

Approved by maintainer merge of [Core PR #72](https://github.com/gonz0w/aervium-core/pull/72), 2026-10-10, revision `403b93d408699615ad6d2064ff3969324b7b2a6f`.

Only the durable identity/bootstrap slice is active. Dependency and exact
format admission remain prerequisites to their product use. The broader M2
roadmap and release claims retain their separate gates.

- [PRD: operator outcomes and scope](PRD.md)
- [EDD: runtime, state and recovery contracts](EDD.md)
- [TDD: requirement traceability and acceptance gates](TDD.md)
- [Research and pinned source evidence](../../program/M2-durable-identity-research.md)
- [Accepted entry decision](../../adr/0002-m2-limited-entry.md)
- [Accepted storage/commit decision](../../adr/0003-m2-durable-identity-transactions.md)
- [Accepted key custody decision](../../adr/0004-m2-local-key-custody.md)

## Approved decision

The maintainer approved a single-account, loopback-only durable lab runtime with
PostgreSQL, a reviewed pgx driver and **unattended restart using an owner-restricted
local key file**. Preserve the ephemeral `aervium-dev` command and its reset
contract. The commit/audit, restore/revocation and bounded implementation sequence
are approved together. Dependencies and exact persistent encodings need their
remaining admission reviews before use.

This package does not close M1. M1 personal testing has no specific result on
record; AWS work remains fully deferred and native AMD64 measured performance
is independently deferred. Existing M1 release, native/client, final-fuzz and
compatibility issues remain open. The accepted entry ADR allows this bounded M2 implementation in parallel with
those acceptance items, without waiving them.

## Admission and implementation order

1. Design and limited entry approval are recorded above. This is the active
   package; old program links point here. CI alone does not approve a design.
2. Complete dependency admission: selected Go driver module graph/checksums,
   all licenses/advisories, exact native PostgreSQL build/package options and
   provenance, BSD service accounts/paths and removal procedure. The
   [native candidate](dependency-native-admission-2026-10-10.md) now records
   PostgreSQL 18.6/pgx v5.11.0 interoperability, exact packages and a clean final
   lab audit. Maintainer acceptance includes explicit ICU bundled-notice review;
   it does not accept persistent formats or qualify host/CI Python tooling.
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
logical contract and prevents unreviewed formats being written. Approved lab
resource/recovery bounds still need measurement. M1 personal
testing and the two deferred environments remain separate manual/acceptance
items. No AWS setup or new performance machine is requested for this design PR.

The [source admission record](dependency-admission-2026-10-10.md) and
[native deployment candidate](dependency-native-admission-2026-10-10.md) retain
their separate locks and observations. The native candidate records 15 distinct
focused checks, 29 observations, removal/reinstall and verified VM teardown.
The [Python development-tool advisory follow-up](https://github.com/gonz0w/aervium-core/issues/76)
tracks the separate host/CI interpreter disposition.
