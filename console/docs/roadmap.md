# Console Roadmap

- **C0 Shell:** session/auth integration, region/account context, service finder, navigation, design tokens/components, API client, error handling.
- **C1 Core IaaS:** IAM/STS, VPC, EC2/AMI, EBS, S3, Route53, ELB workflows.
- **C2 Operations:** metrics/logs/events/audit/usage and Auto Scaling.
- **C3 Managed services:** EFS, secrets, RDS and later services only when their APIs stabilize.
- **Operator track:** Admin API views for hosts, edge nodes, pools, capacity, jobs, maintenance and failures.

The first production console release should coincide with program milestone M8 self-hosting.

## Live work and entry

Use the [stable issue index](milestones/github-roadmap-index.md) and
[shared private Project](https://github.com/users/gonz0w/projects/4) for status,
priority and dependencies. C0–C3 above are Console planning tracks, distinct from
platform C0–C4 compatibility; matching repository milestones use program M0–M16.
The shell/session/read-only design must receive approved PRD/EDD/Test Design
before implementation. Future public/Admin APIs require their own Core contracts
and independent acceptance; no direct storage/operator diagnostic shortcuts.

Local uncommitted dashboard/compatibility drafts remain unadopted proposals.
The migration does not select browser/chart dependencies or qualify live data.

The [C0 shell/session and read-only identity design packet](milestones/C0/PRD.md)
is a draft proposal under Console #11. Its [source manifest](milestones/C0/manifest.md)
separates existing API contracts from proposed Console mechanisms and open
product-policy decisions; publication does not admit implementation.
