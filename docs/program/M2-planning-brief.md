# M2 bootstrap control plane — planning proposal

Status: Proposed planning scope, 2026-10-09. Owner: @gonz0w.
This brief prepares the next design discussion. It does not activate M2,
approve dependencies or replace its required PRD/EDD/TDD and ADR review.

The [initial durable identity research](M2-durable-identity-research.md) records
source-verified storage/driver candidates, key-custody alternatives and the
transaction/recovery questions for the first design review. It remains planning
evidence rather than dependency or implementation approval.

The [first-slice draft design package](M2-durable-identity-design/README.md)
proposes a limited entry decision, PRD/EDD/TDD and transaction/key-custody ADRs.
It is pending maintainer approval. The maintainer selected unattended restart
with an owner-restricted local key file; approval of that preference does not
approve the entire design or activate M2.

## Starting point

The [M2 roadmap](../milestones/ROADMAP.md#m2--bootstrap-control-plane) calls for
durable desired state, controller/jobs, FreeBSD node and OpenBSD edge agents,
an Admin API and bootstrap/upgrade conventions. The
[architecture baseline](../architecture/baseline.md) names PostgreSQL, NATS
and OpenBao where required; those names are planning inputs, not an approved
M2 version, dependency graph, deployment or runtime design.

M1 implements all 23 scoped IAM/STS operations in an isolated, single-account,
process-local developer environment. Its
[selected local qualification](../testing/M1-patched-local-qualification-2026-10-09.md)
was reviewed and merged through [Core #66](https://github.com/gonz0w/bsdcloud-core/pull/66)
and [Conformance #112](https://github.com/gonz0w/bsdcloud-conformance/pull/112).
The executed sources remain Core `5a92996` / Conformance `d6755fb`; the later
documentation merges do not change that evidence boundary.

| M1 gate | Current disposition |
| --- | --- |
| Local BSD, SDK/operator, extended fuzz, offline CLI/SDK and artifact evidence | Completed for the selected pair; evidence PRs merged |
| [Personal testing](https://github.com/gonz0w/bsdcloud-conformance/blob/962c253d4b75f952ef2ef05917b5f398eb103cfe/docs/testing/maintainer-local-testing.md) | No personal result recorded yet |
| [AWS reference](https://github.com/gonz0w/bsdcloud-conformance/issues/20) | Fully deferred until local completion, personal testing and an explicit decision to resume |
| [Dedicated native AMD64 performance](https://github.com/gonz0w/bsdcloud-core/issues/19) | Independently deferred until the measurement environment is available |
| M1 closure and released C1/C2 compatibility | Open under the approved M1 release gates |

Planning can proceed while these gates remain pending. M2 implementation needs
an explicit milestone-entry decision addressing the open M1 prerequisites;
deferral is not a compatibility waiver. Keep the existing M1 evidence and
acceptance issues open for their stated release criteria.

## Recommended order for design

| Slice | Operator outcome to design | Evidence to specify before implementation |
| --- | --- | --- |
| 1. Durable identity and bootstrap | Deliberately provision one local control-plane environment whose identities survive a controlled restart | Persistent-secret threat model, authorization at commit, crash recovery, backup/restore and migration/rollback |
| 2. Durable desired state and jobs | Observe bounded infrastructure work and recover an interrupted operation | State authority, job ownership, retry/idempotency rules, deadlines, stale-worker rejection and audit correlation |
| 3. FreeBSD node and OpenBSD edge agents | Enroll a lab agent and reconcile an explicitly approved operation | Agent identity, least privilege, operation allowlist, ownership/fencing, disconnection and cleanup |
| 4. Bootstrap deployment and Admin API | Install, inspect and upgrade the agreed topology through documented operator contracts | Exact API/authentication boundary, native BSD topology, dependency pins and reproducible setup/recovery |

Start the design with slice 1 because every later controller needs stable
identity and state ownership. Treat the other slices as the M2 planning
inventory. Approving a first slice would not mean the whole milestone is done.
Keep VPC/network programming in M3, bhyve compute in M4 and the Console product
in M8 unless a reviewed scope change explicitly moves them.

Preserve the existing ephemeral developer command and its reset guarantees
while designing the durable runtime as an explicit operator choice. Existing
M1 credentials, temporary bundles and test fixtures must not become an
implicitly imported production datastore. The draft design must state whether
any import is supported and how it is authorized; the default proposal is a
new bootstrap environment with no automatic import.

## Decisions the design must resolve

| Decision | Proposed direction for research | Required review result |
| --- | --- | --- |
| Initial topology | One local, single-account control plane before multi-node behavior | Native BSD roles, resource budget, installation and failure boundaries; no HA claim |
| Authoritative storage | Evaluate the baseline PostgreSQL candidate first | Exact supported version/client, schema and transaction semantics, license/advisory review, BSD installation and removal path |
| Secret protection | Design signing-key protection before persisting identities | Key custody outside stored ciphertext/backups, retrieval/rotation, recovery and compromise consequences; do not assume hashing can replace a SigV4 signing secret |
| Sessions and restart | Choose explicit durable-runtime session behavior | Expiry, revocation, role recreation, lost-response handling and backward compatibility; keep M1 reset behavior unchanged |
| Audit and mutation | Define the durable commit and observable audit outcome together | Crash/failure semantics and reconciliation of unknown outcomes, without inheriting M1's in-memory rollback as a durability guarantee |
| Coordination/events | Establish a concrete job/event requirement before adopting the baseline NATS candidate | Delivery/retry/ordering and ownership contract, or a documented decision to defer a broker for the first slice |
| Operator and agent identity | Separate bootstrap authority, customer principals and agent permissions | Threat model and narrowly bounded enrollment/recovery; exact Admin API and agent interfaces belong in the EDD |
| Upgrade and restore | Design state format evolution before storing credentials | Backup confidentiality, incompatible-version rejection, rollback limits and restore/revocation behavior |

These are design questions, not new API names, schemas, event formats or
dependency selections. New runtime libraries/daemons require the
[dependency review](../engineering/dependency-policy.md). Research and ADRs must
explain any change to the baseline or architecture principles.

## Concrete next deliverable

After the maintainer reviews this proposed scope and decides how M2 may enter
with the deferred M1 gates, create the active milestone package using the
[document lifecycle](../process/document-lifecycle.md):

1. Refresh primary-source OS/dependency research and record exact versions,
   artifact hashes, license/advisory findings and unresolved questions.
2. Write the PRD around the approved operator workflows and measurable budgets.
   Identify exact existing IAM/STS behavior reused or intentionally changed.
3. Write the EDD and TDD together, including persistent secrets, bootstrap,
   transaction/authz boundaries, crash recovery, backup/restore and upgrades.
4. Record storage, key custody, topology and coordination choices in ADRs.
5. Obtain maintainer approval of the linked package before implementation issues
   introduce product behavior or runtime dependencies.

No AWS-specific harness, credential/account setup, live reference call or
infrastructure provisioning is part of this planning step. Personal M1 testing
is a separate manual task; it is not inferred from a PR merge or automation.

## Verification cost

Use the existing [focused verification policy](../engineering/local-ci.md).
This planning change needs documentation/foundation/lint/secret checks only.
Later behavior changes need relevant regression tests and one applicable public
or operator integration check. Batch full/native/extended-fuzz qualification at
approved major checkpoints, while preserving full validation for risk-sensitive
changes selected by the existing policy. Persistence and credential handling
must not be made eligible for a lighter lane merely to reduce cost.

The M2 TDD must name each native execution requirement and its lab prerequisites.
Local QEMU BSD correctness testing can be reused where applicable; emulated
timing does not satisfy the separately deferred native performance gate.
