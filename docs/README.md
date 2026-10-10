# Core Documentation

Canonical structure:

- `architecture/` — current platform architecture and principles.
- `milestones/` — active milestone PRD/EDD/TDD/research package.
- `adr/` — durable decisions.
- `testing/` — core-specific test design and environment notes.
- `operations/` — runbooks added as services become executable.
- `compatibility/` — service/operation support matrix generated with conformance evidence.

Detailed future service designs are intentionally absent until their milestones start.

The [approved M2 first-slice package](milestones/M2-bootstrap-control-plane/README.md)
activates durable identity/bootstrap only, under the accepted entry, transaction
and key-custody ADRs. Its [dependency admission record](milestones/M2-bootstrap-control-plane/dependency-admission-2026-10-10.md)
keeps source review separate from native deployment qualification.

The [planning brief](program/M2-planning-brief.md) retains the broader sequence;
[dated research](program/M2-durable-identity-research.md) retains its historical
candidate evidence. M1 acceptance and the deferred AWS/performance gates remain open.
