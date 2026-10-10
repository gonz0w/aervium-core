# Milestone Roadmap

This file is intentionally high level. A milestone receives detailed PRD/EDD/TDD documents only when it becomes active.

## M0 — Repository and engineering foundation

**Goal:** Make the project safe, reviewable, testable, and maintainable before product code.

**Exit:** All repository/governance/security/document/test scaffolding is active and verified.

## M1 — Compatibility spine and identity

**Goal:** Establish the shared AWS-facing contract used by every later service.

**Candidate scope:**

- Pin AWS model versions.
- Request routing/service identification.
- SigV4 verification.
- Access keys and short-lived sessions.
- IAM/STS minimum viable operations.
- Policy evaluation subset.
- AWS-shaped IDs/ARNs/errors/request IDs.
- Account/tenant, region, AZ, tags, quotas, idempotency primitives.
- Conformance harness first executable slice.

## M2 — Bootstrap control plane

**Goal:** Durable desired state and reconciled infrastructure operations.

The [M2 planning proposal](../program/M2-planning-brief.md) recommends the design
sequence and records the still-open M1 gates. The [approved first-slice package](M2-bootstrap-control-plane/README.md) activates
durable identity/bootstrap only. Dependency/format admission precedes product
implementation; the broader scope below requires later design approval.

**Candidate scope:**

- PostgreSQL state schema conventions.
- NATS/event conventions.
- Controller/job/lease/idempotency framework.
- FreeBSD node agent.
- OpenBSD edge agent.
- Admin API skeleton.
- bootstrap deployment and upgrade conventions.

## M3 — VPC/network foundation

**Goal:** Real tenant networking before general compute.

**Candidate scope:** VPC, subnets, routing, security groups, EIP, IGW/NAT basics, IPAM, edge route/NAT programming, isolation tests.

## M4 — EC2/AMI

**Goal:** Useful bhyve compute controlled by standard AWS clients.

**Candidate scope:** instance lifecycle, types, placement, network attach, keys, images, cloud-init/user data, IMDS-style metadata/role credentials.

## M5 — EBS

**Goal:** Durable attachable storage integrated with instance lifecycle.

**Candidate scope:** zvol lifecycle, attach/detach, snapshot/restore, encryption hooks, ownership leases/fencing, local/network volume classes.

## M6 — S3

**Goal:** Native object storage usable by SDKs and CI/CD.

**Candidate scope:** bucket/object lifecycle, multipart, presigned requests, versioning basics, global IAM integration, backend failure tests.

## M7 — Route53 and ELBv2

**Goal:** Complete a practical hosted-application path.

**Candidate scope:** common DNS records/zones; TCP/HTTP/HTTPS load balancers, listeners, target groups, health checks, certificates.

## M8 — Self-hosted Console v1

**Goal:** Aervium becomes its own first meaningful customer.

**Required proof:** standard Terraform AWS provider provisions the console environment; the console deploys onto Aervium; a user logs in and creates/manages a workload through APIs.

## M9 — Observability, audit, and usage

**Goal:** Production-grade visibility and accountable operations.

**Candidate scope:** API audit stream, metrics, logs, alarms, health, customer-visible events, basic usage meters.

## M10 — HA, recovery, and Auto Scaling

**Goal:** Validate failure behavior rather than merely happy-path orchestration.

**Candidate scope:** control-plane HA, instance recovery, storage failover, edge failover, launch templates, ASG behavior, chaos/fault injection.

## M11–M16

Proceed only from demonstrated demand and stable prerequisites:

- M11 EFS.
- M12 KMS/Secrets/Parameter Store.
- M13 RDS.
- M14 SQS/SNS/EventBridge + Valkey/ElastiCache.
- M15 CloudFormation/API Gateway/Step Functions/ACM/account hierarchy/billing breadth.
- M16 Linux guest compatibility islands for EKS/ECS/Fargate/Lambda-like products.

## Live work tracking

Use the [stable GitHub roadmap index](github-roadmap-index.md) and
[shared private Project](https://github.com/users/gonz0w/projects/4) for live status,
priority and native dependencies. This document retains capability sequencing
and requirements; detailed implementation slices are reviewed at phase entry.
