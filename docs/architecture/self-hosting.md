# Self-Hosting and Dogfood Strategy

## Principle

The cloud should become one of its own most demanding customers as soon as the foundational APIs are trustworthy.

## Bootstrap boundary

The following exists below the tenant cloud and must remain intentionally small:

- physical OpenBSD edge;
- physical FreeBSD control plane;
- physical FreeBSD compute/storage nodes;
- minimal bootstrap state/configuration required to expose APIs.

Higher-level applications should move above that boundary.

## First dogfood workload: Web Console

The Console must be provisioned with standard AWS-compatible tooling, ideally the Terraform AWS Provider pointed at BSD Cloud endpoints.

Target topology:

```text
BSD Cloud API
   |
Terraform
   |
   +-- VPC/subnets/routes/security groups
   +-- FreeBSD console VM A
   +-- FreeBSD console VM B
   +-- load balancer
   +-- Route53-compatible DNS record
   +-- S3 bucket for appropriate non-embedded assets/artifacts
   +-- volume(s) only if stateful needs justify them
   +-- IAM role/session access
```

The Go console should remain mostly stateless. Small critical templates/CSS/HTMX can be embedded into the Go binary; larger documentation/download/release artifacts can exercise S3.

## Dogfood progression

As services mature, internal workloads should use them where appropriate:

| Service | Early internal workload |
|---|---|
| EC2 | console and project services |
| VPC | console/application networks |
| EBS | internal stateful volumes where appropriate |
| S3 | docs, releases, logs, snapshots/artifacts |
| Route53 | platform/customer console DNS |
| ELBv2 | console HA ingress |
| IAM/STS | console/service identities |
| CloudWatch-like | monitor project services |
| CloudTrail-like | audit project operations |
| KMS/Secrets | service secret management |
| RDS | internal managed DB consumers where justified |
| Auto Scaling | console/service scaling |

## Rule

Dogfooding never means the bootstrap/control plane depends circularly on a service that is required to recover that same service. Recovery dependencies must be documented explicitly.
