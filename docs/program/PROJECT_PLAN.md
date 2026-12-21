# Aervium — High-Level Project Plan

**Status:** Approved planning baseline candidate  
**Planning horizon:** Multi-milestone; detailed design is intentionally deferred  
**Primary implementation OS:** FreeBSD  
**Edge OS:** OpenBSD  
**Primary implementation language:** Go  
**UI:** Go + server-rendered HTML5 + hand-authored CSS + HTMX

## 1. Vision

Build an open-source, AWS API-compatible cloud that runs primarily on bare-metal FreeBSD and OpenBSD. Existing AWS-aware tools should be able to move to the platform by changing endpoints and credentials for the operations we explicitly support.

The platform is not an attempt to re-create AWS internally. AWS compatibility exists at the northbound API. Internally, the design should remain BSD-native, small, composable, observable, and understandable.

The first meaningful product proof is **self-hosting**: bootstrap the core platform, use ordinary AWS-compatible APIs and Terraform to provision the network/compute/storage/DNS/load-balancing resources for the Aervium Web Console, deploy the console onto those resources, then use that console to create another workload.

## 2. Program principles

1. **API first.** Every user-facing capability exists through a documented API before or alongside a UI.
2. **Console is a client.** The Web Console never writes directly to control-plane state or infrastructure internals.
3. **BSD hosts remain BSD.** Linux is isolated to explicit bhyve guest pools when unavoidable; no Linuxulator dependency.
4. **Do one thing well.** Prefer small daemons/controllers and explicit interfaces over broad platform frameworks.
5. **Standard library first.** Go standard library and BSD base facilities are preferred. Dependencies need a specific job and owner.
6. **Semantics over syntax.** AWS compatibility includes errors, lifecycle state, pagination, tags, idempotency, waiter behavior, and common workflows—not merely parseable HTTP.
7. **Tests are product artifacts.** Every supported operation has a test story; compatibility claims are backed by reproducible conformance tests.
8. **Research at the point of implementation.** Future milestone designs are not frozen now. Research is refreshed when the milestone starts.
9. **Dogfood continuously.** Once a service is stable enough, migrate suitable internal platform workloads onto it.
10. **Security is server-side.** Browser behavior, HTMX, hidden buttons, and client validation are never trust boundaries.
11. **Operability is part of design.** Health, audit, metrics, failure handling, upgrades, rollback, and data migration are requirements, not cleanup work.
12. **Fewer deep services beat many shallow services.** Publicly claim only operations and workflows that pass the compatibility matrix.

## 3. Program components

The [combined repository](REPOSITORY_STRATEGY.md) contains three Go modules.
The names below identify their responsibilities in the platform plan. For
implemented features, see [the developer preview](../../README.md).

### 3.1 `aervium-core`

Owns the cloud platform:

- AWS protocol gateway and service adapters.
- IAM/STS and authorization engine.
- Accounts, regions/AZs, IDs/ARNs, tags, quotas, jobs, idempotency.
- Service controllers: networking, compute, volumes, object integration, DNS, load balancing, etc.
- FreeBSD/OpenBSD node/edge agents.
- Internal Admin API.
- Deployment manifests/configuration schemas.
- Platform architecture and service design documents.

The core starts as a **monorepo of small binaries**. Repository boundaries should not be used as a substitute for clean service boundaries. Split a component into its own repository only when release cadence, ownership, or reuse justifies the operational cost.

### 3.2 `aervium-console`

Owns human management surfaces:

- Customer/Tenant Console.
- Operator Console frontend.
- AWS-familiar information architecture.
- Go HTTP server, templates, sessions, HTML fragments, CSS design system, HTMX interactions.
- API client layer only—no infrastructure backdoors.

It has an independent release cycle and remains replaceable.

### 3.3 `aervium-conformance`

Owns black-box truth:

- AWS-vs-BSD differential tests.
- AWS CLI and official SDK scenarios.
- Terraform provider acceptance scenarios.
- Test normalization rules and fixtures.
- Negative, failure, upgrade, and workflow tests.
- Compatibility matrix generation.

Keeping this separate makes it harder for implementation details to contaminate compatibility tests.

## 4. Milestone order

The order is dependency-driven. Detailed PRD/EDD/TDD documents are produced at milestone entry—not now.

| Milestone | Outcome | Key dependencies |
|---|---|---|
| **M0** Repository & engineering foundation | Repositories, governance, docs, CI policy, security, test architecture, release rules exist before product code | None |
| **M1** Compatibility spine & identity | Smithy/model pinning, SigV4, IAM/STS subset, accounts, regions/AZs, IDs/ARNs, tags, idempotency, error model | M0 |
| **M2** Bootstrap control plane | API gateway runtime, PostgreSQL state, NATS coordination, controller/job framework, node/edge agents, admin API skeleton | M1 |
| **M3** VPC/network foundation | VPC, subnet, routes, security groups, EIP/IGW/NAT basics; OpenBSD edge programming | M2 |
| **M4** EC2/AMI compute | bhyve scheduling/lifecycle, images, metadata, keys, instance types | M3 |
| **M5** EBS/snapshots | zvol-backed volumes, attach/detach, snapshots, fencing/ownership, baseline durability classes | M4 |
| **M6** S3/object service | Native object backend integrated with global identity; artifacts, multipart, presign, versioning basics | M1/M2; useful to M4/M5 |
| **M7** Route 53 + ELBv2 | Authoritative DNS and load-balanced ingress sufficient for hosted applications | M3/M4 |
| **M8** Self-hosted Console v1 | Terraform provisions console VPC/VMs/storage/DNS/LB; Go/HTMX console runs on Aervium and creates workloads | M1–M7 |
| **M9** Observability & audit productionization | CloudTrail-style API audit, CloudWatch-style metrics/logs, service health, usage meters | M2–M8 |
| **M10** HA, recovery & Auto Scaling | Control-plane HA, instance recovery, storage failover validation, ASG/launch templates | M4/M5/M7/M9 |
| **M11** EFS | NFS/ZFS managed file service | M3/M9/M10 |
| **M12** KMS/Secrets/Parameter Store | OpenBao-backed crypto/secret services | M1/M2/M9 |
| **M13** RDS | PostgreSQL first, MariaDB second; backups/failover/maintenance | M3/M5/M9/M12 |
| **M14** Queues/cache/events | SQS/SNS/EventBridge subset on NATS; ElastiCache/Valkey | M1/M2/M9 |
| **M15** Ecosystem breadth | CloudFormation subset, API Gateway, Step Functions, ACM/Private CA, billing/account hierarchy | Stable prior APIs |
| **M16** Linux compatibility islands | EKS/ECS/Fargate/Lambda-compatible Linux guest pools only where demand justifies cost | Mature IaaS |

S3 may be executed in parallel with late M3/M4 once identity/control-plane foundations are stable. It is listed after EBS only to keep the critical IaaS dependency chain visually clear.

## 5. Milestone entry gate

No implementation milestone starts merely because it is next on the list. Entry requires:

1. **Research refresh** for the exact service and current ecosystem.
2. Pin current reference artifacts: AWS Smithy/API models, AWS CLI/SDK versions, Terraform AWS provider, FreeBSD/OpenBSD releases, selected OSS component versions.
3. Produce/update the milestone **PRD**.
4. Record architectural choices as **ADRs**.
5. Produce/update the milestone **EDD**.
6. Produce the milestone **TDD (Test Design Document)** in parallel with the EDD.
7. Update threat model and dependency/license review.
8. Review service dependency impacts and data migrations.
9. Define release/conformance level required for the milestone.
10. Only then open implementation issues.

A time-boxed research spike may precede PRD/EDD approval, but it must use the Spike template and cannot silently become production code.

## 6. Milestone exit gate

A milestone is complete when:

- Required API operations meet the documented compatibility level.
- TDD-required unit/component/integration/conformance/failure tests pass.
- Native FreeBSD/OpenBSD test lanes pass where relevant.
- Security checks and dependency review pass.
- Upgrade and rollback paths have been exercised where state changes are involved.
- Operator runbook and troubleshooting notes exist.
- Compatibility matrix and user docs are current.
- Metrics/audit events required by the EDD are emitted.
- Release notes identify supported operations and known gaps.
- No P0/P1 defects remain open against milestone exit criteria.

## 7. M0: before the first production line of code

M0 is a real project milestone, not housekeeping. It establishes:

- Organization/repository ownership and license decision.
- GitHub repository rulesets and permissions.
- Trunk-based PR workflow and signed release/tag policy.
- Commit/PR conventions and CODEOWNERS.
- Documentation tree and ADR process.
- PRD/EDD/TDD templates.
- Test taxonomy and compatibility levels.
- Initial CI, native BSD CI approach, and lab-test strategy.
- Dependency policy and software supply-chain controls.
- Security reporting policy and threat-model process.
- Versioning/release/rollback conventions.
- Research capture process.
- Agent/coding-assistant rules.

See `docs/milestones/M0-repository-foundation.md`.

## 8. First public-product target

The first public target should be a **deep IaaS slice**, not a long service checklist:

- IAM/STS subset.
- VPC/subnets/routes/security groups/EIPs.
- EC2/AMI/IMDS.
- EBS/snapshots.
- S3 core workflows.
- Route53 common records.
- ELBv2 TCP/HTTP/HTTPS subset.
- API audit + basic metrics.
- Terraform acceptance for advertised resources.
- Self-hosted Go/HTMX console.

A user should be able to move an ordinary Terraform/CLI workflow to new endpoints and create a useful application environment.

## 9. Program-level definition of success

The platform becomes compelling when all of the following are true:

- Standard AWS tooling operates supported resources without a custom provider.
- The published compatibility matrix is precise and reproducible.
- The customer console is provisioned on the cloud itself using those same APIs.
- Core hosts are FreeBSD/OpenBSD and Linux remains an explicit guest compatibility tier.
- Operators can understand the failure path without a large orchestration framework.
- Every release is tested, attributable, auditable, rollback-aware, and accompanied by provenance/SBOM information.

## Live work tracking

Use the [stable GitHub roadmap index](../milestones/github-roadmap-index.md) and
[shared private Project](https://github.com/users/gonz0w/projects/4) for live status,
priority and native dependencies. This document retains capability sequencing
and requirements; detailed implementation slices are reviewed at phase entry.
