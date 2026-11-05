# Documentation Lifecycle

## Document types

### PRD — Product Requirements Document

Answers **what and why**:

- customer/use case;
- supported AWS operations/workflows;
- compatibility target;
- non-goals;
- user/operator outcomes;
- performance/availability expectations;
- release acceptance criteria.

### EDD — Engineering Design Document

Answers **how**:

- architecture/components;
- data model/state ownership;
- APIs/events;
- security model;
- failure/reconciliation behavior;
- migrations/upgrades/rollback;
- observability;
- deployment topology;
- alternatives/tradeoffs.

### TDD — Test Design Document

In this project, **TDD means Test Design Document**. It answers **how we prove it works**:

- test levels and IDs;
- AWS reference behavior;
- positive/negative cases;
- fixtures;
- failure injection;
- performance limits;
- upgrade/rollback cases;
- security tests;
- compatibility clients and versions;
- required gates for release.

We also practice test-first development where practical, but the acronym TDD in project documents refers to the Test Design Document.

### ADR — Architecture Decision Record

One durable decision, context, options, decision, consequences, and revisit trigger.

### Research Note

Dated evidence used to design a milestone. Research notes are not architectural truth; ADRs/EDDs convert research into decisions.

### Spike

Time-boxed experiment with a question, time budget, disposable artifacts, results, and next decision. Spike code is not production code unless it is reviewed through the normal implementation process afterward.

## Milestone document state

Every milestone uses these states:

`Proposed → Researching → Draft → Review → Approved → Implementing → Validating → Released → Superseded`

## Just-in-time design rule

Do **not** write detailed PRD/EDD/TDD documents months ahead of execution. At milestone start:

1. create a milestone folder from templates;
2. refresh research;
3. pin reference versions;
4. write PRD;
5. write EDD and TDD together;
6. record decisions as ADRs;
7. approve before implementation.

This is deliberate. FreeBSD, OpenBSD, AWS APIs, Terraform behavior, and upstream OSS components will evolve while the program is being built.

## Documentation-as-code rules

- Markdown is canonical for living design docs.
- Documents live beside the code/repository they govern.
- Changes to behavior require corresponding doc changes in the same PR.
- Do not hide important design decisions only in issues/chat.
- Every EDD links to its PRD, TDD, relevant ADRs, and research notes.
- Every TDD assigns stable test IDs used by automated tests where practical.
- Superseded docs remain in Git history; current docs clearly identify replacements.
- Diagrams should be text-based where practical (Mermaid/ASCII) so changes are reviewable.

## Research artifact manifest

Each milestone research folder contains a `manifest.md` or machine-readable equivalent with:

- research date;
- AWS Smithy/API model commit/version;
- AWS CLI version;
- SDK versions used;
- Terraform AWS Provider version;
- FreeBSD release(s);
- OpenBSD release(s);
- candidate dependency versions;
- links to primary documentation;
- known behavior observed in deployed/reference systems.
