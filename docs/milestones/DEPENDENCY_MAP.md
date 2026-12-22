# Service Dependency Map

## Critical path

```text
M0 Repository / Engineering Foundation
 |
 v
M1 Compatibility Spine + IAM/STS
 |
 v
M2 Control Plane Runtime + Controllers + Node/Edge Agents
 |
 v
M3 VPC / Network Foundation
 |
 v
M4 EC2 / AMI / Metadata
 |
 v
M5 EBS / Snapshot / Fencing
 |
 +----------------------+------------------+
 |                      |                  |
 v                      v                  v
M6 S3              M7 Route53         M7 ELBv2
 |                      |                  |
 +----------------------+------------------+
                        |
                        v
               M8 Self-Hosted Console
                        |
                        v
               M9 Observability/Audit
                        |
          +-------------+-------------+
          |                           |
          v                           v
       M10 HA/ASG                   M12 KMS/Secrets
          |                           |
       M11 EFS                        +-------> M13 RDS
                                      |
                                      +-------> managed services
```

The [limited M2 entry decision](../adr/0002-m2-limited-entry.md) allowed
durable identity and bootstrap work to begin before [M1 development
acceptance](https://github.com/gonz0w/aervium-core/issues/1). The decision
still limits M2 scope. [Release testing](https://github.com/gonz0w/aervium-core/issues/120)
remains separate.

## Why identity comes first

Every service needs principal identity, signing, authorization, resource naming, tags, request IDs, and consistent errors. Duplicating these per service creates irreversible compatibility drift.

## Why networking precedes compute

Compute without stable VPC semantics creates temporary networking paths that must later be migrated. We want the first VM lifecycle tests to exercise the real subnet, security-group, route, and edge model.

## Why EBS follows compute quickly

Persistent volumes, snapshots, root/data-disk behavior, and host-failure recovery shape the compute model. They should not be bolted on after EC2 semantics are considered “done.”

## Why S3 is early but can run in parallel

S3 is not a hard dependency for the earliest bhyve lifecycle, but it becomes useful almost immediately for artifacts, images, logs, snapshots, CI/CD, docs, and console assets. It can begin once identity/control-plane contracts stabilize.

## Why Route53 + ELB complete the first application slice

Compute + network + storage is infrastructure. DNS + load balancing makes it a usable hosted application platform and unlocks self-hosting of the console.

## Cross-cutting dependencies

These are not standalone milestones; they are capabilities that mature continuously:

- audit events;
- metrics and health;
- usage metering;
- quota enforcement;
- job durability/idempotency;
- API version/conformance matrix;
- upgrade/rollback;
- security threat model;
- documentation/runbooks.
