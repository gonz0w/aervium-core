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

At [M9 entry](https://github.com/gonz0w/aervium-core/issues/134), review
[delivery evidence and ownership](../architecture/principles.md#application-delivery-and-runtime-scaling).
Check reused names across accounts, late release markers, revoked access
and missing samples. Preserve Core audit authority and independent clients.

## M10 — HA, recovery, and Auto Scaling

**Goal:** Validate failure behavior rather than merely happy-path orchestration.

**Candidate scope:** control-plane HA, instance recovery, storage failover, edge failover, launch templates, ASG behavior, chaos/fault injection.

For [M10 qualification](https://github.com/gonz0w/aervium-core/issues/135),
exercise scaling with the delivery client offline, a concurrent limit change
and a lost operation response. Compare actual capacity and audit receipts
against the accepted policy. Keep the owner unchanged and require the
newer limit to survive a stale proposal. Reconcile the lost response
without a duplicate action. Verify a stale client cannot become a second
controller. Retain independent API compatibility and recovery gates.

## M11–M16

Proceed only from demonstrated demand and stable prerequisites:

- M11 EFS.
- M12 KMS/Secrets/Parameter Store.
- M13 RDS.
- M14 SQS/SNS/EventBridge + Valkey/ElastiCache.
- M15 CloudFormation/API Gateway/Step Functions/ACM/account hierarchy/billing breadth.
- M16 Linux guest compatibility islands for EKS/ECS/Fargate/Lambda-like products.

## Optional infrastructure providers

Use the [pinned provider management standard](../providers/README.md) for
this study. The local snapshot includes the schema and synthetic exchanges.

Aervium owns the AWS-facing API, tenant authorization, resource bindings and
change status. A local implementation or an explicitly enrolled provider may
supply individual capabilities. Keep standalone operation and independent
bootstrap. A disconnected provider leaves observed state unavailable. Never
silently transfer ownership or redirect a pending change.

The proposed remote management profile uses strict versioned JSON over HTTPS
with mutual TLS. Version 1.0 covers scoped capability discovery, observation
and generation-bound previews only. Require separate client and server trust,
per-binding grants, bounded messages, explicit unsupported and stale outcomes,
and independent service observations. Review the pinned schema and test
vectors before implementation. No new runtime dependency or M2 scope change.

- [M3 entry](https://github.com/gonz0w/aervium-core/issues/122) evaluates an
  [Arxwall edge preview](https://github.com/gonz0w/arxwall-core/issues/70)
  for one TCP/IPv4 flow on an existing commissioned segment. Keep IPAM,
  routes and security groups in Aervium. Reject stale or overlapping bindings.
  Preserve independent confirmation and recovery at the edge.
- [M7 entry](https://github.com/gonz0w/aervium-core/issues/130) evaluates a
  [Nomvium private record](https://github.com/gonz0w/nomvium/issues/409)
  in a pre-bound isolated zone. Keep hosted-zone identity, VPC association
  and change tracking in Aervium. Require independent DNS answers before
  claiming propagation. Public authority needs separate qualification.

Neither study grants write authority or replaces native gates, independent
conformance, client compatibility or the M8 Terraform proof.

## Live work tracking

Use the [stable GitHub roadmap index](github-roadmap-index.md) and
[shared private Project](https://github.com/users/gonz0w/projects/4) for live status,
priority and native dependencies. This document retains capability sequencing
and requirements; detailed implementation slices are reviewed at phase entry.

## Suite service reuse

At milestone entry, check existing Suite services and planned capabilities before
building a parallel implementation. Prefer qualified reuse. Record any gap, local
fallback and recovery test in the owning issue. Preserve standalone operation and
all native gates.

- [#122](https://github.com/gonz0w/aervium-core/issues/122) Prefer Arxwall for commissioned edge policy (gonz0w/arxwall-core#70). Retain VPC, IPAM, routes, security groups and isolation here. Preview one bound flow without activation.
- [#124](https://github.com/gonz0w/aervium-core/issues/124) Prefer Bootweave for repeatable install inputs. Verify image provenance and independent boot. Aervium owns AMI registration, scheduling and bhyve lifecycle.
- [#126](https://github.com/gonz0w/aervium-core/issues/126) Evaluate Horvium before adding a storage manager. Prove block attachment, fencing, snapshot consistency and interrupted detach separately from file access.
- [#128](https://github.com/gonz0w/aervium-core/issues/128) Evaluate an existing object engine before building one. Verify signed requests, multipart recovery, listing, versions and checksums. NAS capacity alone cannot satisfy S3.
- [#130](https://github.com/gonz0w/aervium-core/issues/130) Prefer Nomvium for private records (gonz0w/nomvium#409) and evaluate Vectivium for listeners and target health. Check propagation and routing independently. Keep Aegvium inspection explicit.
- [#132](https://github.com/gonz0w/aervium-core/issues/132) Exercise the unmodified Terraform AWS provider through plan, apply, refresh, an empty second plan and destroy of a disposable counterpart. Deploy the console through APIs and create a workload from it.
- [#134](https://github.com/gonz0w/aervium-core/issues/134) Prefer a read-only telemetry consumer for incident correlation. Keep authoritative audit, access control and CloudWatch semantics here. Test missing signals separately from service outages.
- [#136](https://github.com/gonz0w/aervium-core/issues/136) Measure controller and provider loss, stale ownership, fencing and restore across independent hosts. Preserve management access without tenant DNS, guests or a broker.
- [#138](https://github.com/gonz0w/aervium-core/issues/138) Evaluate Horvium NFS exports (gonz0w/horvium#152) for EFS. Test client isolation, mount recovery and denied access independently of block snapshots.
- [#140](https://github.com/gonz0w/aervium-core/issues/140) Evaluate an existing secrets engine separately from certificate issuance. Require scoped key use, rotation, revocation and independent recovery before claiming KMS or parameter support.
- [#142](https://github.com/gonz0w/aervium-core/issues/142) Prefer a qualified PostgreSQL service controller. Keep RDS lifecycle and policy here. Verify independent restore, permissions and failover before advertising those operations.
- [#144](https://github.com/gonz0w/aervium-core/issues/144) Evaluate a managed NATS and JetStream provider. Verify visibility timeouts, redelivery, fan-out and event routing separately. Isolate controller traffic from tenants and assess cache semantics separately.
- [#146](https://github.com/gonz0w/aervium-core/issues/146) Reuse Codevium delivery intent (gonz0w/codevium#34) and a qualified private issuer where appropriate. Aervium alone manages delegated stack children and ACM resource status. Test interrupted reconciliation and certificate rotation.

### AWS client acceptance

Pin the Smithy model, endpoint and client versions per advertised operation.
Keep SigV4, IAM, tenant policy, IDs, errors and lifecycle in Aervium for all
backends. Record fields, defaults, filters, pagination, tags, retries, drift,
waiters and deviations in a machine-readable support matrix. Require stock CLI
and official SDK scenarios plus the standard Terraform AWS provider for each
advertised resource. Record only sanitized endpoint, region and trust assumptions
and the credential method. Exclude credentials, tokens, private keys and state.
A custom provider cannot satisfy this gate. Keep reference comparisons and
native acceptance separate from offline fixtures.

Use versioned JSON over mutually authenticated HTTPS for remote provider
management. Discovery, observation and preview are the only initial operations
for the two DNS and edge studies. Require a separate reviewed contract for
writes. Bind one writer per scope and stop changes on ambiguous ownership.

## Optional agent access

After M4 qualifies an instance description operation, evaluate one
[read-only MCP mapping](../architecture/baseline.md#optional-mcp-tools).
Compare two clients with the stock AWS CLI and independent inventory.
Check tenant isolation, denied fields, pagination, stale credentials and
outage with no fallback to AWS. At M15 consider change-set inspection
only for admitted stack operations. Require separate review for execution.
Neither study changes milestone order, AWS CLI, SDK or Terraform acceptance,
or native qualification. A2A is deferred.
