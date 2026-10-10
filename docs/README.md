# Core Documentation

Canonical structure:

- `architecture/` — current platform architecture and principles.
- `milestones/` — active milestone PRD/EDD/TDD/research package.
- `adr/` — durable decisions.
- `testing/` — core-specific test design and environment notes.
- `operations/` — runbooks added as services become executable.
- `compatibility/` — service/operation support matrix generated with conformance evidence.

Detailed future service designs are intentionally absent until their milestones start.

The [M2 planning proposal](program/M2-planning-brief.md) prepares the next scope
review while M1 acceptance remains open. It is not an approved implementation
design.

The [durable identity research](program/M2-durable-identity-research.md) supports
that scope review with pinned candidate source evidence and unresolved custody,
commit/audit and restore decisions.

The [M2 first-slice draft](program/M2-durable-identity-design/README.md) contains
the proposed durable identity/bootstrap review package and explicit entry gate.
It remains under `program/` until the maintainer approves milestone entry.
