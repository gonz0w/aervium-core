# GitHub roadmap index

Use the [shared private Project](https://github.com/users/gonz0w/projects/4),
[canonical cross-repository index](https://github.com/gonz0w/aervium-core/blob/main/docs/milestones/github-roadmap-index.md)
and [workflow](../engineering/github-workflow.md). GitHub owns live status,
priority and native dependencies; approved Git designs and exact candidate
receipts remain authoritative. These are stable links, not a progress queue.

## Repository outcomes

### M0 — Repository and Engineering Foundation

- [M0 evidence: conformance foundation review](https://github.com/gonz0w/aervium-conformance/issues/114)

### M1 — Compatibility Spine and Identity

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

- [M2 acceptance: durable public identity compatibility](https://github.com/gonz0w/aervium-conformance/issues/115)
- [M2 acceptance: native recovery and operator budgets](https://github.com/gonz0w/aervium-conformance/issues/116)
- [docs: adopt issue-driven GitHub roadmap workflow](https://github.com/gonz0w/aervium-conformance/issues/132)
- [research: inventory Python advisory reachability in conformance](https://github.com/gonz0w/aervium-conformance/issues/133)

### M3 — VPC/Network Foundation

- [M3 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/118)

### M4 — EC2/AMI Compute

- [M4 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/119)

### M5 — EBS/Snapshots

- [M5 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/120)

### M6 — S3/Object Service

- [M6 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/121)

### M7 — Route 53 and ELBv2

- [M7 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/122)

### M8 — Self-hosted Console v1

- [M8 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/123)

### M9 — Observability and Audit

- [M9 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/124)

### M10 — HA, Recovery and Auto Scaling

- [M10 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/125)

### M11 — EFS

- [M11 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/126)

### M12 — KMS/Secrets/Parameter Store

- [M12 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/127)

### M13 — RDS

- [M13 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/128)

### M14 — Queues/Cache/Events

- [M14 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/129)

### M15 — Ecosystem Breadth

- [M15 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/130)

### M16 — Linux Compatibility Islands

- [M16 research: review independent capability qualification plan](https://github.com/gonz0w/aervium-conformance/issues/131)

Broader phase/native/integration/browser/performance/release acceptance remains
with the coordinating gates. Do not infer phase closure from merged components.
AWS reference and dedicated AMD64 performance remain deferred.

The [dated Python tooling inventory](../engineering/python-tooling-review-2026-10-13.md)
under Conformance #133 supplies source/artifact/import/input evidence to Core #76.
It proposes no pin change or scanner suppression and grants no native/runtime
acceptance. GitHub owns live review status and dependencies.
