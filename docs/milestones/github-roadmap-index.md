# GitHub roadmap index

Live status, priorities and dependencies belong to the [shared private Project](https://github.com/users/gonz0w/projects/4)
and linked issues. The [canonical workflow](../engineering/github-workflow.md)
defines pickup, manual synchronization and evidence-based closure.

The [capability roadmap](ROADMAP.md), [program plan](../program/PROJECT_PLAN.md),
[dependency map](DEPENDENCY_MAP.md), approved designs/contracts/ADRs/Test Designs
and candidate receipts remain authoritative in Git. These stable links are not a
duplicate progress checklist. Milestones have no delivery dates.

## Coordinating capability gates

| Phase | Core gate | Core milestone | Console milestone | Conformance milestone |
| --- | --- | --- | --- | --- |
| M0 — Repository and Engineering Foundation | [M0 acceptance gate: repository and engineering foundation](https://github.com/gonz0w/aervium-core/issues/102) | [Core](https://github.com/gonz0w/aervium-core/milestone/1) | [Console](https://github.com/gonz0w/aervium-console/milestone/1) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/1) |
| M1 — Compatibility Spine and Identity | [M1 acceptance gate: compatibility spine and identity](https://github.com/gonz0w/aervium-core/issues/1) | [Core](https://github.com/gonz0w/aervium-core/milestone/2) | [Console](https://github.com/gonz0w/aervium-console/milestone/2) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/2) |
| M2 — Bootstrap Control Plane | [M2 acceptance gate: bootstrap control plane](https://github.com/gonz0w/aervium-core/issues/104) | [Core](https://github.com/gonz0w/aervium-core/milestone/3) | [Console](https://github.com/gonz0w/aervium-console/milestone/3) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/3) |
| M3 — VPC/Network Foundation | [M3 acceptance gate: VPC/Network Foundation](https://github.com/gonz0w/aervium-core/issues/121) | [Core](https://github.com/gonz0w/aervium-core/milestone/4) | [Console](https://github.com/gonz0w/aervium-console/milestone/4) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/4) |
| M4 — EC2/AMI Compute | [M4 acceptance gate: EC2/AMI Compute](https://github.com/gonz0w/aervium-core/issues/123) | [Core](https://github.com/gonz0w/aervium-core/milestone/5) | [Console](https://github.com/gonz0w/aervium-console/milestone/5) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/5) |
| M5 — EBS/Snapshots | [M5 acceptance gate: EBS/Snapshots](https://github.com/gonz0w/aervium-core/issues/125) | [Core](https://github.com/gonz0w/aervium-core/milestone/6) | [Console](https://github.com/gonz0w/aervium-console/milestone/6) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/6) |
| M6 — S3/Object Service | [M6 acceptance gate: S3/Object Service](https://github.com/gonz0w/aervium-core/issues/127) | [Core](https://github.com/gonz0w/aervium-core/milestone/7) | [Console](https://github.com/gonz0w/aervium-console/milestone/7) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/7) |
| M7 — Route 53 and ELBv2 | [M7 acceptance gate: Route 53 and ELBv2](https://github.com/gonz0w/aervium-core/issues/129) | [Core](https://github.com/gonz0w/aervium-core/milestone/8) | [Console](https://github.com/gonz0w/aervium-console/milestone/8) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/8) |
| M8 — Self-hosted Console v1 | [M8 acceptance gate: Self-hosted Console v1](https://github.com/gonz0w/aervium-core/issues/131) | [Core](https://github.com/gonz0w/aervium-core/milestone/9) | [Console](https://github.com/gonz0w/aervium-console/milestone/9) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/9) |
| M9 — Observability and Audit | [M9 acceptance gate: Observability and Audit](https://github.com/gonz0w/aervium-core/issues/133) | [Core](https://github.com/gonz0w/aervium-core/milestone/10) | [Console](https://github.com/gonz0w/aervium-console/milestone/10) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/10) |
| M10 — HA, Recovery and Auto Scaling | [M10 acceptance gate: HA, Recovery and Auto Scaling](https://github.com/gonz0w/aervium-core/issues/135) | [Core](https://github.com/gonz0w/aervium-core/milestone/11) | [Console](https://github.com/gonz0w/aervium-console/milestone/11) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/11) |
| M11 — EFS | [M11 acceptance gate: EFS](https://github.com/gonz0w/aervium-core/issues/137) | [Core](https://github.com/gonz0w/aervium-core/milestone/12) | [Console](https://github.com/gonz0w/aervium-console/milestone/12) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/12) |
| M12 — KMS/Secrets/Parameter Store | [M12 acceptance gate: KMS/Secrets/Parameter Store](https://github.com/gonz0w/aervium-core/issues/139) | [Core](https://github.com/gonz0w/aervium-core/milestone/13) | [Console](https://github.com/gonz0w/aervium-console/milestone/13) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/13) |
| M13 — RDS | [M13 acceptance gate: RDS](https://github.com/gonz0w/aervium-core/issues/141) | [Core](https://github.com/gonz0w/aervium-core/milestone/14) | [Console](https://github.com/gonz0w/aervium-console/milestone/14) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/14) |
| M14 — Queues/Cache/Events | [M14 acceptance gate: Queues/Cache/Events](https://github.com/gonz0w/aervium-core/issues/143) | [Core](https://github.com/gonz0w/aervium-core/milestone/15) | [Console](https://github.com/gonz0w/aervium-console/milestone/15) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/15) |
| M15 — Ecosystem Breadth | [M15 acceptance gate: Ecosystem Breadth](https://github.com/gonz0w/aervium-core/issues/145) | [Core](https://github.com/gonz0w/aervium-core/milestone/16) | [Console](https://github.com/gonz0w/aervium-console/milestone/16) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/16) |
| M16 — Linux Compatibility Islands | [M16 acceptance gate: Linux Compatibility Islands](https://github.com/gonz0w/aervium-core/issues/147) | [Core](https://github.com/gonz0w/aervium-core/milestone/17) | [Console](https://github.com/gonz0w/aervium-console/milestone/17) | [Conformance](https://github.com/gonz0w/aervium-conformance/milestone/17) |

M0 closure is historical and retains unavailable private security controls.
Core #1 records the maintainer's M1 development acceptance. [Core #120](https://github.com/gonz0w/aervium-core/issues/120)
retains beta testing, release qualification and C1/C2 decisions. ADR-0002
admits only the limited durable identity and bootstrap slice of M2.

AWS work and dedicated native AMD64 measured performance remain deferred.
Console's C0–C3 are UI planning tracks, not platform compatibility levels.
Uncommitted local dashboard drafts are not adopted by this migration.

## Scoped outcome links

### M0 — Repository and Engineering Foundation

**Core**

- [M0 evidence: core foundation review](https://github.com/gonz0w/aervium-core/issues/103)

**Console**

- [M0 evidence: console foundation review](https://github.com/gonz0w/aervium-console/issues/10)

**Conformance**

- [M0 evidence: conformance foundation review](https://github.com/gonz0w/aervium-conformance/issues/114)


### M1 — Compatibility Spine and Identity

**Core**

- [ci: focus routine regressions and batch full checkpoints](https://github.com/gonz0w/aervium-core/issues/51)
- [ci: move verification to local compute](https://github.com/gonz0w/aervium-core/issues/48)
- [ci: prevent background Git maintenance during fixture cleanup](https://github.com/gonz0w/aervium-core/issues/40)
- [test(performance): measure the M1 FreeBSD release budget](https://github.com/gonz0w/aervium-core/issues/19)
- [test(release): record extended fuzz acceptance](https://github.com/gonz0w/aervium-core/issues/18)
- [docs(iam): record merged native M1 acceptance evidence](https://github.com/gonz0w/aervium-core/issues/16)
- [ci: execute M1 product acceptance on native BSD](https://github.com/gonz0w/aervium-core/issues/14)
- [feat(dev): add bounded M1 operator diagnostics](https://github.com/gonz0w/aervium-core/issues/12)
- [feat(sts): implement roles trust and temporary sessions](https://github.com/gonz0w/aervium-core/issues/10)
- [feat(iam): implement users keys and inline policies](https://github.com/gonz0w/aervium-core/issues/8)
- [feat(sts): implement the signed developer identity probe](https://github.com/gonz0w/aervium-core/issues/5)
- [M1: select candidate and review release evidence](https://github.com/gonz0w/aervium-core/issues/120)

**Console**

- [ci: move verification to local compute](https://github.com/gonz0w/aervium-console/issues/4)
- [ci: prevent background Git maintenance during fixture cleanup](https://github.com/gonz0w/aervium-console/issues/2)

**Conformance**

- [test(query): complete all-operation raw GET and POST coverage](https://github.com/gonz0w/aervium-conformance/issues/97)
- [ci: move verification to local compute](https://github.com/gonz0w/aervium-conformance/issues/53)
- [test(iam): complete role policy pagination coverage](https://github.com/gonz0w/aervium-conformance/issues/50)
- [test(iam): complete user policy pagination coverage](https://github.com/gonz0w/aervium-conformance/issues/48)
- [test(iam): exercise role replacement between ListRoles pages](https://github.com/gonz0w/aervium-conformance/issues/45)
- [test(iam): cover complete ListRoles SDK pagination](https://github.com/gonz0w/aervium-conformance/issues/43)
- [ci: prevent background Git maintenance during fixture cleanup](https://github.com/gonz0w/aervium-conformance/issues/41)
- [test(cli): run the two pinned M1 client workflows](https://github.com/gonz0w/aervium-conformance/issues/21)
- [test(reference): prepare the bounded M1 AWS comparison](https://github.com/gonz0w/aervium-conformance/issues/20)
- [test(recovery): cover lost-response mutation outcomes](https://github.com/gonz0w/aervium-conformance/issues/19)
- [test(isolation): compare independent identity fixtures](https://github.com/gonz0w/aervium-conformance/issues/18)
- [test(operator): prove process reset and fail-closed startup](https://github.com/gonz0w/aervium-conformance/issues/17)
- [research(cli): verify installer and record dependency review gaps](https://github.com/gonz0w/aervium-conformance/issues/15)
- [fix(native): use safe identifiers for endpoint rejection subtests](https://github.com/gonz0w/aervium-conformance/issues/13)
- [ci: execute native BSD SDK and operator acceptance](https://github.com/gonz0w/aervium-conformance/issues/11)
- [test(dev): verify M1 operator diagnostics and audit redaction](https://github.com/gonz0w/aervium-conformance/issues/9)
- [test(sts): cover role trust and temporary session lifecycle](https://github.com/gonz0w/aervium-conformance/issues/7)
- [test(iam): cover users keys and inline policies](https://github.com/gonz0w/aervium-conformance/issues/5)
- [test(sts): add the independent developer identity probe](https://github.com/gonz0w/aervium-conformance/issues/2)
- [M1: record maintainer local preview testing](https://github.com/gonz0w/aervium-conformance/issues/117)


### M2 — Bootstrap Control Plane

**Core**

- [test: qualify installed FreeBSD identity helper](https://github.com/gonz0w/aervium-core/issues/100)
- [M2: bound sequential libc helper observation and cleanup](https://github.com/gonz0w/aervium-core/issues/98)
- [feat: retain M2 registry and helper source custody](https://github.com/gonz0w/aervium-core/issues/96)
- [feat: capture native M2 kernel credentials](https://github.com/gonz0w/aervium-core/issues/94)
- [Implement isolated M2 local identity inventory and policy checks](https://github.com/gonz0w/aervium-core/issues/92)
- [Define the M2 local identity and group admission boundary](https://github.com/gonz0w/aervium-core/issues/90)
- [feat: qualify read-only native configuration custody](https://github.com/gonz0w/aervium-core/issues/88)
- [feat: implement isolated durable configuration admission](https://github.com/gonz0w/aervium-core/issues/86)
- [Review M2 durable configuration and target ownership contract](https://github.com/gonz0w/aervium-core/issues/84)
- [Qualify read-only FreeBSD wrapping-key file custody](https://github.com/gonz0w/aervium-core/issues/82)
- [Implement admitted v1 key-ring parsing and envelope decryption](https://github.com/gonz0w/aervium-core/issues/80)
- [Admit M2 wrapping-key and encrypted-envelope formats before writes](https://github.com/gonz0w/aervium-core/issues/78)
- [Review Python development tooling against CVE-2025-15367](https://github.com/gonz0w/aervium-core/issues/76)
- [Complete native PostgreSQL dependency admission in an isolated FreeBSD lab](https://github.com/gonz0w/aervium-core/issues/75)
- [Record M2 design approval and source dependency admission](https://github.com/gonz0w/aervium-core/issues/73)
- [design(m2): review durable identity bootstrap and limited entry](https://github.com/gonz0w/aervium-core/issues/71)
- [research(m2): review initial durable identity and bootstrap evidence](https://github.com/gonz0w/aervium-core/issues/69)
- [M2 first-slice acceptance: durable identity and bootstrap](https://github.com/gonz0w/aervium-core/issues/105)
- [M2: Integrate live local identity custody](https://github.com/gonz0w/aervium-core/issues/106)
- [M2: Review private live identity lifetime ownership](https://github.com/gonz0w/aervium-core/issues/157)
- [M2: Implement detached identity observation-plan boundary](https://github.com/gonz0w/aervium-core/issues/159)
- [M2: Relocate and qualify the private custody-side helper executor](https://github.com/gonz0w/aervium-core/issues/161)
- [M2: Preserve terminal source cleanup failures](https://github.com/gonz0w/aervium-core/issues/163)
- [M2: Implement private identity lifetime scheduling](https://github.com/gonz0w/aervium-core/issues/165)
- [M2: Compose isolated private native identity ownership](https://github.com/gonz0w/aervium-core/issues/167)
- [M2: Qualify native identity-owner cancellation barriers](https://github.com/gonz0w/aervium-core/issues/169)
- [M2: Qualify native identity-owner source-edge substitutions](https://github.com/gonz0w/aervium-core/issues/171)
- [M2: Qualify native identity-owner source metadata changes](https://github.com/gonz0w/aervium-core/issues/173)
- [M2: Qualify native identity-owner source content changes](https://github.com/gonz0w/aervium-core/issues/175)
- [M2: Qualify native identity-owner ancestor metadata changes](https://github.com/gonz0w/aervium-core/issues/177)
- [M2: Retain configuration and wrapping-key custody](https://github.com/gonz0w/aervium-core/issues/107)
- [M2: Qualify native target separation and PGDATA binding](https://github.com/gonz0w/aervium-core/issues/108)
- [M2: Implement environment and PostgreSQL ownership guards](https://github.com/gonz0w/aervium-core/issues/109)
- [M2: Admit initial durable schema and typed payloads](https://github.com/gonz0w/aervium-core/issues/110)
- [M2: Admit typed secret payload v1 codecs](https://github.com/gonz0w/aervium-core/issues/151)
- [M2: Implement isolated authenticated typed payload reader](https://github.com/gonz0w/aervium-core/issues/153)
- [M2: Implement isolated canonical typed payload encoders](https://github.com/gonz0w/aervium-core/issues/155)
- [M2: Admit offline provisioning and runtime operator contracts](https://github.com/gonz0w/aervium-core/issues/111)
- [M2: Implement durable state and atomic audit admission](https://github.com/gonz0w/aervium-core/issues/112)
- [M2: Deliver explicit offline provisioning](https://github.com/gonz0w/aervium-core/issues/113)
- [M2: Deliver durable restart and public adapter integration](https://github.com/gonz0w/aervium-core/issues/114)
- [M2: Deliver bounded durable audit export](https://github.com/gonz0w/aervium-core/issues/115)
- [M2: Admit backup, restore and rotation formats](https://github.com/gonz0w/aervium-core/issues/116)
- [M2: Deliver isolated backup and fresh-authority restore](https://github.com/gonz0w/aervium-core/issues/117)
- [M2: Deliver recoverable offline key rotation](https://github.com/gonz0w/aervium-core/issues/118)
- [M2: Qualify durable upgrade and rollback rejection](https://github.com/gonz0w/aervium-core/issues/119)
- [docs: adopt issue-driven GitHub roadmap workflow](https://github.com/gonz0w/aervium-core/issues/149)

**Console**

- [docs: adopt issue-driven GitHub roadmap workflow](https://github.com/gonz0w/aervium-console/issues/21)
- [research: inventory Python advisory reachability in console](https://github.com/gonz0w/aervium-console/issues/22)

**Conformance**

- [M2 acceptance: durable public identity compatibility](https://github.com/gonz0w/aervium-conformance/issues/115)
- [M2 acceptance: native recovery and operator budgets](https://github.com/gonz0w/aervium-conformance/issues/116)
- [docs: adopt issue-driven GitHub roadmap workflow](https://github.com/gonz0w/aervium-conformance/issues/132)
- [research: inventory Python advisory reachability in conformance](https://github.com/gonz0w/aervium-conformance/issues/133)


### M3 — VPC/Network Foundation

**Core**

- [M3 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/122)

**Conformance**

- [M3 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/118)


### M4 — EC2/AMI Compute

**Core**

- [M4 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/124)

**Conformance**

- [M4 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/119)


### M5 — EBS/Snapshots

**Core**

- [M5 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/126)

**Conformance**

- [M5 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/120)


### M6 — S3/Object Service

**Core**

- [M6 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/128)

**Conformance**

- [M6 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/121)


### M7 — Route 53 and ELBv2

**Core**

- [M7 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/130)

**Conformance**

- [M7 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/122)


### M8 — Self-hosted Console v1

**Core**

- [M8 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/132)

**Console**

- [Console C0 research: admit shell, session and read-only identity design](https://github.com/gonz0w/aervium-console/issues/11)
- [M8 Console research: review self-hosted IaaS workflows](https://github.com/gonz0w/aervium-console/issues/12)

**Conformance**

- [M8 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/123)


### M9 — Observability and Audit

**Core**

- [M9 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/134)

**Console**

- [M9 Console research: review operations and observable evidence](https://github.com/gonz0w/aervium-console/issues/13)

**Conformance**

- [M9 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/124)


### M10 — HA, Recovery and Auto Scaling

**Core**

- [M10 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/136)

**Console**

- [M10 Console research: review Auto Scaling and recovery](https://github.com/gonz0w/aervium-console/issues/14)

**Conformance**

- [M10 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/125)


### M11 — EFS

**Core**

- [M11 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/138)

**Console**

- [M11 Console research: review managed file service](https://github.com/gonz0w/aervium-console/issues/15)

**Conformance**

- [M11 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/126)


### M12 — KMS/Secrets/Parameter Store

**Core**

- [M12 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/140)

**Console**

- [M12 Console research: review secret management](https://github.com/gonz0w/aervium-console/issues/16)

**Conformance**

- [M12 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/127)


### M13 — RDS

**Core**

- [M13 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/142)

**Console**

- [M13 Console research: review managed databases](https://github.com/gonz0w/aervium-console/issues/17)

**Conformance**

- [M13 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/128)


### M14 — Queues/Cache/Events

**Core**

- [M14 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/144)

**Console**

- [M14 Console research: review queues/cache/events](https://github.com/gonz0w/aervium-console/issues/18)

**Conformance**

- [M14 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/129)


### M15 — Ecosystem Breadth

**Core**

- [M15 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/146)

**Console**

- [M15 Console research: review ecosystem and account workflows](https://github.com/gonz0w/aervium-console/issues/19)

**Conformance**

- [M15 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/130)


### M16 — Linux Compatibility Islands

**Core**

- [M16 research: review capability entry and implementation slices](https://github.com/gonz0w/aervium-core/issues/148)

**Console**

- [M16 Console research: review Linux guest services](https://github.com/gonz0w/aervium-console/issues/20)

**Conformance**

- [M16 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/131)

## Evidence boundaries and maintenance

The [M0 closure receipt](../engineering/bootstrap-status.md),
[M1 selected local qualification](../testing/M1-patched-local-qualification-2026-10-09.md),
[M1 compatibility matrix](../compatibility/M1-identity-probe.md) and
[M2 approved first slice](M2-bootstrap-control-plane/README.md) establish scope.
Merged isolated M2 byte/native/helper components retain their own receipts; they
do not qualify live identity lifetime, target/ownership, persistence, restore or
complete runtime acceptance. Installed-helper PR #101 is still a review candidate
at migration, not merged evidence. Failed, skipped and historical results remain
in their Git receipts and preserved issue histories.

Future phase entry issues own bounded research/design outcomes. Requirement IDs
and executable implementation slices must be reviewed at pickup; the roadmap does
not invent future operations, APIs or delivery dates. Use native parent/blocker
relationships in addition to the body links.

See [migration verification](github-roadmap-migration-2026-10-10.md) for the one-time
audit. Later issue changes are not synchronized back into progress lists in Git.

The bounded [native credential admission slice (Core #179)](https://github.com/gonz0w/aervium-core/issues/179)
adds initial bad-credential rejection through the private owner;
[exact candidate evidence](../testing/M2-native-owner-credentials.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [zero-exit observation slice (Core #181)](https://github.com/gonz0w/aervium-core/issues/181)
adds successful stale/truncated synthetic output rejection through the native owner;
[exact candidate evidence](../testing/M2-native-owner-observations.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [helper execution slice (Core #183)](https://github.com/gonz0w/aervium-core/issues/183)
adds six synthetic execution failures at all eighteen slots through the native owner;
[exact candidate evidence](../testing/M2-native-owner-execution.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [Wait/pipe uncertainty slice (Core #185)](https://github.com/gonz0w/aervium-core/issues/185)
adds sticky native shutdown and retained sources after synthetic Wait/pipe faults;
[exact candidate evidence](../testing/M2-native-owner-wait-pipes.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [active-child cancellation/deadline slice (Core #187)](https://github.com/gonz0w/aervium-core/issues/187)
adds running-child rejection and confirmed source-release ordering at every query
slot for both roles; [exact candidate evidence](../testing/M2-native-owner-active-child.md)
remains in Git. Live status and dependencies remain in GitHub;
broad #106 acceptance stays open.

The bounded [completion/concurrency slice (Core #189)](https://github.com/gonz0w/aervium-core/issues/189)
qualifies deterministic cancellation/close/overlap/completion orders for both roles;
[exact candidate evidence](../testing/M2-native-owner-completion.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [descriptor release/FD-reuse slice (Core #191)](https://github.com/gonz0w/aervium-core/issues/191)
qualifies real close failures at every owned descriptor for both roles;
[exact candidate evidence](../testing/M2-native-owner-release.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [repeated-lifetime/stale-copy slice (Core #193)](https://github.com/gonz0w/aervium-core/issues/193)
qualifies ordinary successive owners under the 64-FD limit for both roles;
[exact candidate evidence](../testing/M2-native-owner-cycles.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [partial-source cleanup slice (Core #195)](https://github.com/gonz0w/aervium-core/issues/195)
qualifies ordinary fixed-owner construction rejection under descriptor exhaustion;
[exact candidate evidence](../testing/M2-native-owner-partial.md) remains in Git.
Live status and dependencies remain in GitHub; broad #106 acceptance stays open.

The bounded [real set-ID executable slice (Core
#197)](https://github.com/gonz0w/aervium-core/issues/197) covers actual exec-established
early taint/triplet rejection and ordinary both-role controls; [exact candidate
evidence](../testing/M2-native-owner-setid.md) remains in Git. Full #106/#107/#105 gates
stay open.

The bounded [durable reservation contract review (Core #199)](https://github.com/gonz0w/aervium-core/issues/199)
belongs to schema/payload gate #110. The [proposed contract](M2-bootstrap-control-plane/reservation-contract-v1.md)
and [planned fault matrix](M2-bootstrap-control-plane/reservation-test-design-v1.md)
remain authoritative in Git; live status/dependencies remain in GitHub.

The bounded [UTC time/watermark contract review (Core #201)](https://github.com/gonz0w/aervium-core/issues/201)
belongs to schema gate #110. The [proposed contract](M2-bootstrap-control-plane/time-state-contract-v1.md),
[ADR-0005](../adr/0005-m2-durable-time-admission.md) and
[planned matrix](M2-bootstrap-control-plane/time-state-test-design-v1.md) remain
authoritative in Git; live status/dependencies remain in GitHub.

The bounded [UTC metadata/arithmetic component (Core #203)](https://github.com/gonz0w/aervium-core/issues/203)
belongs to schema gate #110; its [portable evidence and limits](../testing/M2-time-format-components.md)
remain in Git. Live status/dependencies remain in GitHub; native clock/database/
session/TLS/runtime acceptance stays open.

The [bookkeeping schema candidate](M2-bootstrap-control-plane/bookkeeping-schema-v1.md)
and [planned B01–B14 matrix](M2-bootstrap-control-plane/bookkeeping-schema-test-design-v1.md)
are tracked by [Core #205](https://github.com/gonz0w/aervium-core/issues/205) under #110.
They supply a bounded physical review slice, with complete schema and runtime
acceptance still open; live status/dependencies remain in GitHub.

The [identity-state schema candidate](M2-bootstrap-control-plane/identity-state-schema-v1.md)
and [planned I01–I16 matrix](M2-bootstrap-control-plane/identity-state-schema-test-design-v1.md)
are tracked by [Core #207](https://github.com/gonz0w/aervium-core/issues/207) under #110.
The bookkeeping slice was admitted in Core PR #206; complete audit/certificate/
manifest and runtime acceptance stay open. GitHub retains live status/dependencies.

The [audit/export schema candidate](M2-bootstrap-control-plane/audit-export-schema-v1.md),
[synthetic proposal bytes](M2-bootstrap-control-plane/audit-record-vectors-v1.json) and
[planned A01–A16 matrix](M2-bootstrap-control-plane/audit-export-schema-test-design-v1.md)
are tracked by [Core #209](https://github.com/gonz0w/aervium-core/issues/209) under #110.
Identity-state admission is recorded by merged Core PR #208; complete CA/cursor/
manifest/operator and runtime acceptance remain open. GitHub owns live status/dependencies.

The [endpoint trust/cursor schema candidate](M2-bootstrap-control-plane/endpoint-trust-schema-v1.md)
and [planned E01–E18 matrix](M2-bootstrap-control-plane/endpoint-trust-schema-test-design-v1.md)
are tracked by [Core #211](https://github.com/gonz0w/aervium-core/issues/211) under #110.
Audit/export design admission is recorded by merged Core PR #210. Complete
creator/catalog/role/version manifest, operator and runtime acceptance remain open;
GitHub retains live status/dependencies.

The [initial schema/creator/role/version manifest candidate](M2-bootstrap-control-plane/schema-manifest-v1.md),
[source inventory](M2-bootstrap-control-plane/schema-source-inventory-v1.json) and
[planned M01–M16 matrix](M2-bootstrap-control-plane/schema-manifest-test-design-v1.md)
are tracked by [Core #213](https://github.com/gonz0w/aervium-core/issues/213) under #110.
Endpoint admission is recorded by merged Core PR #212. Exact compiled SQL/native
catalog baseline, operator and runtime acceptance remain open; GitHub owns live
status and dependencies.

The [concrete initial SQL/native permission fixture](M2-bootstrap-control-plane/schema-native-fixture-v1/README.md)
is tracked by [Core #215](https://github.com/gonz0w/aervium-core/issues/215) under #110.
[172 bounded native observations](../testing/M2-schema-native-fixture.md) retain exact
sources, failed attempts and complete teardown; full startup catalog/role/version
implementation and broader gates stay open. GitHub retains live tracking.

The [catalog-projection contract](M2-bootstrap-control-plane/catalog-projection-contract-v1.md)
and [planned C01–C14 matrix](M2-bootstrap-control-plane/catalog-projection-test-design-v1.md)
are tracked by [Core #217](https://github.com/gonz0w/aervium-core/issues/217) under #110.
Merged Core PR #216 supplies bounded initial SQL/ACL evidence, not a complete
runtime catalog baseline. Git owns the proposed comparison/collection design;
GitHub owns current status, priority and native dependencies.

The [isolated canonical catalog byte component](../testing/M2-catalog-byte-components.md)
is tracked by [Core #219](https://github.com/gonz0w/aervium-core/issues/219) under #110.
Projection design was admitted in merged Core PR #218; byte evidence supplies
C03/C12 subsets only. Complete native profile and startup gates remain open;
GitHub retains live status and native dependencies.

The proposed [protected-role collection slice](M2-bootstrap-control-plane/catalog-role-slice-v1.md)
and [focused Test Design](M2-bootstrap-control-plane/catalog-role-slice-test-design-v1.md)
are tracked by [Core #221](https://github.com/gonz0w/aervium-core/issues/221) under #110.
Merged Core PR #220 supplies the byte primitive, not native collection/profile
authority. All live pickup/review/dependency state remains in GitHub.

The [isolated protected-role query component](../testing/M2-catalog-role-components.md)
is tracked by [Core #223](https://github.com/gonz0w/aervium-core/issues/223) under #110.
Role-slice design was admitted in merged Core PR #222; synthetic result/cleanup
subsets do not provide a native backend/profile or startup authority. GitHub
retains live status and native dependencies.

The [disposable protected-role backend proposal](M2-bootstrap-control-plane/catalog-role-backend-v1.md)
and [planned BK01–BK10 Test Design](M2-bootstrap-control-plane/catalog-role-backend-test-design-v1.md)
are tracked by [Core #225](https://github.com/gonz0w/aervium-core/issues/225) under #110.
Merged Core PR #224 supplies the isolated query mapper; this proposal defines its
missing native configuration/transport/session/cleanup entry. GitHub retains live
status and native dependencies; implementation, upkeep and qualification remain
separate from complete catalog/startup acceptance.

The [isolated protected-role wire/transport guards](../testing/M2-catalog-role-wire-guards.md)
are tracked by [Core #227](https://github.com/gonz0w/aervium-core/issues/227) under #110.
Backend design was admitted in PR #226; portable protocol/net.Conn evidence does
not provide a runnable/native backend or startup authority. GitHub retains live
status and dependencies; full worker/controller/native work remains separate.

The [isolated private protected-role worker adapter](../testing/M2-catalog-role-worker-adapter.md)
is tracked by [Core #229](https://github.com/gonz0w/aervium-core/issues/229) under #110.
Merged PR #228 supplies wire/transport guards; adapter evidence covers synthetic
framed streams through the role collector. GitHub retains live status/dependencies;
actual pgx/process/controller/server/observer/native admission remains separate.

The [isolated protected-role pgx worker](../testing/M2-catalog-role-pgx-worker.md)
is tracked by [Core #231](https://github.com/gonz0w/aervium-core/issues/231) under #110.
Merged PR #230 supplies the parent Session adapter. Independent synthetic driver
exchange and live adapter/collector evidence do not provide native peer/snapshot/
process/server/observer or startup authority. GitHub owns status/dependencies;
controller/observer, inherited builder upkeep and native admission remain separate.

The [protected-role process-owner proposal](M2-bootstrap-control-plane/catalog-role-process-owner-v1.md)
and [planned PO01–PO12](M2-bootstrap-control-plane/catalog-role-process-owner-test-design-v1.md)
are tracked by [Core #233](https://github.com/gonz0w/aervium-core/issues/233) under #110.
Merged PR #232 supplies the isolated pgx worker. Fixed source/identity launch,
independent Wait/pipe joins, held cleanup/controller bridge and observer/native
admission remain separate; GitHub owns live status and dependencies.

The [private protected-role client supervision component](../testing/M2-catalog-role-client-supervisor.md)
is tracked by [Core #235](https://github.com/gonz0w/aervium-core/issues/235) under #110.
Process-owner design was admitted in merged Core PR #234. Selected actual host
process/file-pipe evidence supplies neither a validated arrival queue nor native
source/peer/controller/observer authority. GitHub owns live status/dependencies.

The [protected-role frame-arrival component](../testing/M2-catalog-role-frame-arrival.md)
is tracked by [Core #237](https://github.com/gonz0w/aervium-core/issues/237) under #110.
Merged Core PR #236 supplies client supervision. Receive/commit evidence is local;
full native Owner/controller/observer admission remains separate. GitHub owns live
status and dependencies.

The admitted [combined protected-role fixture-control boundary](M2-bootstrap-control-plane/catalog-role-fixture-control-v1.md)
and [FC01–FC14 Test Design](M2-bootstrap-control-plane/catalog-role-fixture-control-test-design-v1.md)
are tracked by [Core #239](https://github.com/gonz0w/aervium-core/issues/239) under #110.
Merged Core PR #238 supplies validated local arrival order; concrete controller/
Owner/observer/supervisor and native acceptance still require reviewed implementation.
GitHub owns live status, priority and dependencies.

The combined fixture-control design was admitted through [Core PR #240](https://github.com/gonz0w/aervium-core/pull/240),
merge `f099fb17fc8593c31f31e52a6e381c5e0ab5d7cb`.
[Host fixture and isolated observer driver evidence](../testing/M2-catalog-role-fixture-integration.md)
is tracked by [Core #241](https://github.com/gonz0w/aervium-core/issues/241) under #110.
The batch composes both peers, bounded permits, real process joins and independent
teardown with synthetic source/kernel/server/VM authority. No new installed native
executable or native baseline is admitted; complete native/resource/runtime and
release gates remain open. GitHub owns live status, priority and dependencies.

The [dated cross-repository Python tooling review](../engineering/python-tooling-review-2026-10-13.md)
records current artifacts, import/input boundaries and a proposed bounded advisory
disposition under Core #76. The advisory, vendor metadata differences, unexecuted
native/delegated paths and builder-upkeep gate remain visible. GitHub owns live
review status; this record changes no interpreter pin or scanner policy.

The proposed [local catalog builder upkeep contract](../engineering/native-builder-upkeep-v1.md)
and [planned BU-T01–BU-T14 matrix](../engineering/native-builder-upkeep-test-design-v1.md)
continue Core #76 with a [delegated-source review](../testing/native-builder-source-review-2026-10-13.md).
The pinned helper release matches immutable source, but the current hosted digest
check follows initial execution. Local guest inventory/removal/base preparation,
new installed catalog executable/ABI/profile admission and actual native evidence
remain separate. GitHub owns review status and dependencies; no native gate closes.

The [standalone catalog preparation implementation/evidence](../testing/M2-catalog-builder-preparation.md)
is tracked by [Core #245](https://github.com/gonz0w/aervium-core/issues/245) under #76.
One source-bound local preparation passes complete graph/removal/runtime/library/
audit/teardown checks; wrong-archive entry and real host fault regressions are
separate. Seven failed/nonqualifying native candidates remain in the receipt.
Full native fault/two-install/catalog/helper/ABI/runtime/release and remaining
guest/CLI/hosted/vendor boundaries remain open. GitHub owns status/dependencies.

The [catalog native packet security boundary](../testing/M2-catalog-native-packets.md),
[Core #247](https://github.com/gonz0w/aervium-core/issues/247) under schema gate #110,
combines strict ancillary parsing, actual local descriptor cleanup, bounded
packet/deadline ownership and source-derived FreeBSD acquisition/profile review.
Host subsets and cross-build/static checks supply no installed executable or
measured native credential/FD/EOF authority; all broader gates stay open.

The admitted [installed catalog custody/launch boundary](M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[Core #249](https://github.com/gonz0w/aervium-core/issues/249) under #110, combines
manifest/seed/live-target, restricted bootstrap/environment, fd-3 and server/
process/stdio/supervisor handoff in one design-review batch. [LC01–LC12](M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md)
and [source/shape evidence](../testing/M2-catalog-installed-fixture-custody-review.md)
remain separate from implementation and actual installed/native admission.
Maintainer merge of Core #250 admits design/build only. The
[private installed byte-binding batch](../testing/M2-catalog-installed-bindings.md),
[Core #251](https://github.com/gonz0w/aervium-core/issues/251), groups every
comparison format and stream with independent integration/fault coverage at the
security boundary. Installed source/kernel/descriptor/sealing/process/same-VM
composition, actual new binaries/profile review and full native qualification
remain open under #110; byte comparisons cannot unblock runtime admission.
The [root source/target-seal batch](../testing/M2-catalog-installed-sources.md),
[Core #253](https://github.com/gonz0w/aervium-core/issues/253), groups fixed
sources, root/public inventory, descriptor/ACL/digest, exclusive seal and terminal
lifetime work at one security boundary. Portable faults/copy/GC/race and native
source/cross evidence supply no executed native filesystem/credential/entry or
process/driver/FD/same-VM/complete catalog acceptance.

The [root process/fd-handoff batch](../testing/M2-catalog-root-processes.md), [Core #255](https://github.com/gonz0w/aervium-core/issues/255), combines fixed helper launch, original/duplicate handoff, actual Start/Wait/stdio, bounded private server diagnostics and terminal shared cleanup. Host faults/races and native cross/source review supply no installed entry, PostgreSQL library/source, full protocol/driver/same-VM or catalog/runtime admission.

- [Core #257 — packet-backed root/Owner handshake](https://github.com/gonz0w/aervium-core/issues/257): bounded protocol/worker integration; [Git evidence](../testing/M2-catalog-packet-dialogues.md), native/controller/full fixture acceptance remains separate.

- [Core #259 — two-peer root controller and terminal joins](https://github.com/gonz0w/aervium-core/issues/259): [component evidence](../testing/M2-catalog-controller.md); host/synthetic orchestration, no installed/native/host-VM acceptance closure.

- [Core #261 — exact native packet measurement candidate/plan](https://github.com/gonz0w/aervium-core/issues/261): [Git evidence](../testing/M2-native-packet-measurement-candidate.md); source/build review precedes any new guest execution, actual result remains separate.

- [Core #265 — p5 packet candidate replacement review](https://github.com/gonz0w/aervium-core/issues/265): [Git evidence](../testing/M2-native-packet-p5-candidate.md); exact replacement review precedes native execution, broader gates remain open.

- [Core #267 — actual packet entry refusal](https://github.com/gonz0w/aervium-core/issues/267) and [Core #268 — corrected exact environment candidate](https://github.com/gonz0w/aervium-core/issues/268): [Git evidence](../testing/M2-native-packet-entry-admission.md); all six cases remain unexecuted and the replacement requires review before a fresh run.

- [Core #270 — actual root credential refusal](https://github.com/gonz0w/aervium-core/issues/270) and [Core #271 — explicit root launcher candidate](https://github.com/gonz0w/aervium-core/issues/271): [Git evidence](../testing/M2-native-packet-root-admission.md); all six primitive cases remain unrun, strict root/environment profile and full native/catalog gates remain required.

- [Core #273 — actual six-case packet observation](https://github.com/gonz0w/aervium-core/issues/273) and [Core #274 — record-semantics replacement review](https://github.com/gonz0w/aervium-core/issues/274): [Git evidence](../testing/M2-native-packet-record-semantics.md); four quiet subtests pass, two initial predicates fail, aggregate/installed gates remain open. No replacement execution before exact review.

- [Core #276 — reviewed packet candidate preparation observation](https://github.com/gonz0w/aervium-core/issues/276): [dated Git evidence](../testing/M2-native-packet-preparation-observation-2026-10-16.md); SSH banner timeout before mutation/upload, all six replacement cases NOT_RUN, independent cleanup/input checks pass. A future unchanged-candidate attempt requires a fresh complete preparation lease.

- [Core #278 — fresh unchanged-candidate observation](https://github.com/gonz0w/aervium-core/issues/278) and [Core #279 — cleanup-scope candidate review](https://github.com/gonz0w/aervium-core/issues/279): [Git evidence](../testing/M2-native-packet-cleanup-scope.md); all six bodies completed after fresh clean preparation, two deferred registry checks failed, aggregate remains failed. Replacement retains per-pair descriptor/release and final global-registry checks; exact review precedes native regression.

- [Core #281 — corrected root packet primitive qualification](https://github.com/gonz0w/aervium-core/issues/281): [dated Git receipt](../testing/M2-native-packet-qualification-2026-10-16.md); all six exact #280 candidate cases and independent outer custody PASS after fresh clean preparation. Earlier failures retained; installed entry/FD3/cross-process/full catalog/runtime/release remain open.

- [Core #283 — inherited child packet custody](https://github.com/gonz0w/aervium-core/issues/283) and [Core #284 — first-admit child bootstrap](https://github.com/gonz0w/aervium-core/issues/284): one related private component batch; [Git evidence](../testing/M2-catalog-child-entry.md). Host worker/scheduling and FreeBSD source/cross-build evidence leave concrete installed parent/source/entry, native inheritance/PG and full catalog/runtime/release gates open.

- [Core #286 — retained child sources](https://github.com/gonz0w/aervium-core/issues/286) and [Core #287 — fixed entry/kernel parent binding](https://github.com/gonz0w/aervium-core/issues/287): one related private source/entry/bootstrap batch; [Git evidence](../testing/M2-catalog-child-admission.md). Host worker/fault/custody and FreeBSD source/cross-build checks leave installed binaries, complete FD/parent/native/PG/same-VM/catalog/runtime/release qualification open.

The related [fixed worker launch and complete local collection component #289](https://github.com/gonz0w/aervium-core/issues/289)
travels with #286/#287 in Core PR #288. Its [Git evidence](../testing/M2-catalog-child-worker.md)
records actual host subprocess/Start/final-join coverage and the remaining native
FD/entry/observer/PG/host qualification boundary. GitHub owns its live status.

- [Core #290 — authenticated one-shot child observer and isolated driver custody](https://github.com/gonz0w/aervium-core/issues/290): [Git evidence](../testing/M2-catalog-child-observer.md), actual host driver/connection/cleanup with synthetic target/SQL/parent/source providers; native installed socket/entry/FD/OS/same-VM/full gates remain separate.

- [Core #292 — fixed native observer socket and namespace custody](https://github.com/gonz0w/aervium-core/issues/292): [source/build and component evidence](../testing/M2-catalog-observer-native-socket.md); source/cross-build plus synthetic/real-host-driver fault composition, no executed native socket/FD/stdio/entry/SQL/OS or broader acceptance.

- [Core #294 — bounded descriptor inspection and native exec candidate](https://github.com/gonz0w/aervium-core/issues/294): [source/build and host evidence](../testing/M2-native-fd-measurement.md), exact plan and focused Test Design; native execution and complete installed FD/entry/stdio/SSH/catalog/runtime acceptance remain separate.
- [Core #296 — actual descriptor and exec observation](https://github.com/gonz0w/aervium-core/issues/296): [dated failed attempt](../testing/M2-native-fd-observation-2026-10-18.md), SELF_TABLE PASS / STDIO_EXEC FAIL / four later NOT_RUN, with independently confirmed outer teardown and unchanged original inputs. Child predicate remains unknown; no aggregate qualification.
- [Core #297 — redacted diagnostics and replacement descriptor candidate](https://github.com/gonz0w/aervium-core/issues/297): [historical source/build checkpoint](../testing/M2-native-fd-diagnostic-candidate-2026-10-18.md), fixed failure classes, signed archive and two fresh identical builds; its separate #299 actual observation retains the partial failure. Broader installed/native/runtime gates stay open.
- [Core #299 — actual descriptor diagnostic observation](https://github.com/gonz0w/aervium-core/issues/299): [dated receipt](../testing/M2-native-fd-diagnostic-observation-2026-10-18.md), SELF_TABLE PASS / STDIO_EXEC CHILD_LAYOUT_PSEUDO / four NOT_RUN, independent outer teardown/input checks PASS. No raw row/path/prison/access value inferred.
- [Core #300 — exact chroot/duplex profile correction](https://github.com/gonz0w/aervium-core/issues/300): [signed/reproduced candidate review](../testing/M2-native-fd-profile-candidate-2026-10-18.md), separate actual non-jailed guards, strict anonymous-pipe access, independent readbacks and hostile/cancel/redaction regressions. Corrected native cases remain unexecuted; full gates stay open.
