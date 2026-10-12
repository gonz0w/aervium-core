# Testing and Conformance Strategy

Testing is part of the product contract. A cloud that provisions infrastructure but cannot demonstrate repeatable behavior under failure is not finished.

## 1. Test levels

### T0 — Static/repository checks

- formatting;
- generated-file consistency;
- configuration validation;
- forbidden dependency/import rules;
- license/security metadata;
- docs/link checks where practical.

### T1 — Unit tests

Pure logic: parsers, policy evaluation, state transitions, validation, pagination, filters, ID handling, normalization.

### T2 — Component tests

One service/controller with controlled fakes or ephemeral local dependencies. Verify reconciliation, job retries, idempotency, and error mapping.

### T3 — Native OS integration tests

Run on actual FreeBSD/OpenBSD VMs or lab hosts. Exercise system facilities rather than mocks: ZFS, PF/IPFW, bhyve where hardware permits, relayd, NSD, etc.

### T4 — API conformance tests

Black-box tests through supported AWS endpoints using official clients. No direct database or agent access.

### T5 — Workflow/tool compatibility tests

- AWS CLI scenarios.
- Official SDK scenarios.
- Terraform AWS Provider plan/apply/destroy.
- CI/CD representative workflows.

### T6 — System/E2E tests

Multi-service user flows across real control-plane and data-plane nodes.

### T7 — Failure/chaos/recovery tests

Kill controller nodes, drop storage paths, restart edge nodes, expire leases, interrupt jobs, corrupt/invalidate requests, and verify recovery/fencing.

### T8 — Upgrade/rollback tests

State migration forward/backward where supported, mixed-version windows, failed upgrade recovery, data compatibility.

### T9 — Performance/regression tests

API latency, reconcile time, rule-update scale, instance launch time, IOPS/throughput classes, memory/CPU budgets, console response/asset budgets.

## 2. Golden AWS compatibility loop

For safe/low-cost operations:

1. Pin exact AWS API model and client versions.
2. Execute a scenario against AWS reference infrastructure.
3. Capture normalized request/response/state-transition observations.
4. Execute the same scenario against Aervium.
5. Compare behavior, not nondeterministic IDs/timestamps.
6. Record intentional differences.
7. Add regression coverage before declaring operation support.

Reference tests must use disposable accounts/resources, budget caps, explicit allowlists, and automatic cleanup.

## 3. Compatibility levels

| Level | Meaning | Required evidence |
|---|---|---|
| C0 Protocol | request parses/response serializes | protocol tests |
| C1 Operation | documented operation/fields work | unit + component + API test |
| C2 Workflow | common multi-call lifecycle converges | SDK/CLI scenario |
| C3 Tool | named external tool works without custom provider/plugin | pinned Terraform/CI acceptance |
| C4 Production | HA, failures, upgrades, quotas, audit and performance validated | system + failure + upgrade + perf gates |

Public documentation must state the level actually achieved.

## 4. Test Design Documents

Every implementation milestone creates a TDD before implementation begins. Each requirement should map to one or more stable test IDs, for example:

- `IAM-SIGV4-001`
- `VPC-SG-STATEFUL-003`
- `EC2-LIFECYCLE-STOPSTART-002`
- `EBS-FENCE-FAILOVER-004`
- `S3-MPU-ABORT-006`

Bug fixes add regression tests with traceability to the issue.

## 5. Native BSD CI strategy

GitHub's official hosted/self-hosted runner support does not provide FreeBSD/OpenBSD runners directly. The initial plan is:

- Linux-hosted GitHub Actions for repo/static/cross-build tasks.
- QEMU-backed FreeBSD/OpenBSD GitHub Actions using a pinned VM action for native userland tests.
- A project lab/bare-metal gate for bhyve, ZFS failover, physical NIC/network, storage, and edge-failover tests that cannot be trusted under nested virtualization.

Cirrus CI is not selected: its service announced shutdown in 2026. The BSD test plan must not depend on it.

## 6. Fuzzing

Go's native fuzzing should be used for high-risk parsers and protocol boundaries, especially:

- SigV4 canonicalization;
- query/XML/JSON protocol parsing;
- IAM policy parsing/evaluation;
- ID/ARN parsing;
- filters and pagination tokens;
- metadata service input;
- admin/public API decoders.

Seed corpora include captured valid/invalid reference cases.

## 7. Console tests

The Console adds:

- Go handler/template tests;
- API-client contract tests;
- CSRF/session/authz tests;
- HTML response and HTMX fragment tests;
- browser workflow tests for critical paths;
- accessibility checks;
- performance budgets for response size, static assets, server latency, and memory.

The browser test never becomes the authorization test; API denial cases are tested directly.

## M2 audit/export candidate verification

The [audit/export candidate](../milestones/M2-bootstrap-control-plane/audit-export-schema-v1.md)
and [planned A01–A16 matrix](../milestones/M2-bootstrap-control-plane/audit-export-schema-test-design-v1.md)
separate standalone synthetic byte checks from future native SQL/commit/file/
custody/cap/public evidence. [Golden proposal vectors](../milestones/M2-bootstrap-control-plane/audit-record-vectors-v1.json)
include reproducible grammar/length/hash checks; they do not qualify durable
audit/export. Historical M1/component receipts keep their exact scope.

## M2 endpoint trust/cursor candidate verification

The [endpoint trust/cursor candidate](../milestones/M2-bootstrap-control-plane/endpoint-trust-schema-v1.md)
and [planned E01–E18 matrix](../milestones/M2-bootstrap-control-plane/endpoint-trust-schema-test-design-v1.md)
separate profile/SQL design from native key/certificate/time/ownership and
independent client evidence. No native/private/public test is claimed from this
documentation; historical M1 and isolated codec receipts retain their scope.

## M2 initial manifest candidate verification

The [manifest candidate](../milestones/M2-bootstrap-control-plane/schema-manifest-v1.md),
[source inventory](../milestones/M2-bootstrap-control-plane/schema-source-inventory-v1.json)
and [planned M01–M16 matrix](../milestones/M2-bootstrap-control-plane/schema-manifest-test-design-v1.md)
separate lexical source reproduction from native catalog/creator/ACL/peer/version
and runtime evidence. No compiled installation, SQL execution or native/public
acceptance follows from inventory hashes or repository documentation checks.

## M2 concrete SQL fixture evidence

The [disposable native schema fixture](../milestones/M2-bootstrap-control-plane/schema-native-fixture-v1/README.md)
and [dated evidence](M2-schema-native-fixture.md) qualify 172 focused SQL/role/ACL/
bookkeeping observations. Zero-row DML and limited catalog projection are explicitly
bounded; complete native/public/private/operator/resource matrices remain open.
The exact signed source, failed attempts and cleanup are retained. Existing CI
conservatively selects full Go verification for .py/.psql sources; no selector
weakening or repeated full native/client checkpoint is added.

## M2 symbolic catalog projection review

The [projection proposal](../milestones/M2-bootstrap-control-plane/catalog-projection-contract-v1.md)
and [planned C01–C14 matrix](../milestones/M2-bootstrap-control-plane/catalog-projection-test-design-v1.md)
separate reviewed semantic/encoding/visibility/bounds design from two-install
native baseline, drift and product startup qualification. Documentation checks
do not pass those cases. Keep the existing 172-observation fixture receipt and
failed attempts at their own exact source/scope; run focused collection/drift
cases after admission, and product snapshot/cleanup integration separately.

The [canonical byte component](M2-catalog-byte-components.md) qualifies C03/C12
portable grammar/structural-budget subsets with independent golden encoder,
boundary/corruption/race and focused fuzz checks. Generic canonical bytes/digest
are not semantic catalog validation. Native profile/two-install/drift and product
ownership/startup evidence stay separate; historical full checkpoints keep scope.
