# Architecture Baseline

This document captures the decisions from the initial research and the subsequent Web Console/self-hosting discussion. It is a baseline, not a frozen implementation design.

## Physical/logical shape

```text
Internet / Customer WAN
        |
   OpenBSD edge pair
 PF / CARP / relayd / bgpd / iked / NSD
        |
  AWS-compatible API endpoints
        |
  FreeBSD control-plane cluster
 API gateway | IAM/STS | controllers | jobs
 PostgreSQL | NATS | OpenBao where required
        |
 -------------------------------------------------
 |                    |                          |
FreeBSD compute    FreeBSD storage          Service hosts
bhyve              ZFS/zvol/CTL/HAST        jails/VMs
```

## Execution boundaries

- **EC2-like instances:** bhyve VMs.
- **Internal control services:** FreeBSD jails where isolation requirements fit.
- **Managed service lower tiers:** jails are acceptable where documented.
- **Higher-isolation managed services:** bhyve VMs.
- **Linux ecosystem workloads:** Linux bhyve guests only.

## Edge responsibilities

OpenBSD is preferred for:

- public firewall/NAT;
- highly available VIPs;
- public routing/BGP;
- VPN;
- authoritative public DNS;
- ingress/load balancing where relayd is sufficient;
- TLS/ACME edge functions.

## Storage baseline

- ZFS datasets/zvols are foundational.
- EBS-like block service starts with one zvol per volume.
- Local direct attach is allowed for local classes.
- Remote attach uses FreeBSD storage export facilities where required.
- Snapshot durability is separate from live-volume durability.
- Initial VM HA assumes fencing + restart/recovery, not transparent live migration.

## API baseline

- AWS-published API models are pinned as versioned external inputs.
- SigV4 is implemented centrally.
- Every service reuses central principal/authz behavior.
- Support is published by operation and field, not vague service labels.
- Terraform AWS Provider, AWS CLI, and official SDKs are primary compatibility clients.

## Self-hosting baseline

The bootstrap layer exists below the cloud and must be minimal. After core APIs work, higher-level platform workloads should move onto tenant-like cloud resources.

The first flagship dogfood deployment is the Web Console:

1. Terraform points to BSD Cloud endpoints.
2. Terraform creates console VPC/subnets/security groups.
3. It provisions FreeBSD console VMs and any volumes/buckets.
4. It creates DNS and load-balancer resources.
5. The console binary is deployed.
6. Operators log into the console.
7. The console creates another VM through public APIs.

That workflow is both a product demonstration and an end-to-end acceptance suite.
