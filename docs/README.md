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

The [admitted typed secret payload v1](milestones/M2-bootstrap-control-plane/secret-payload-format-v1.md)
and [synthetic vectors](milestones/M2-bootstrap-control-plane/secret-payload-vectors-v1.json)
refine plaintext codecs under schema gate Core #110, admitted through PR #152.
The [isolated typed reader](testing/M2-typed-payload-reader.md) adds authenticated
read-only decoding. The [isolated encoders](testing/M2-typed-payload-encoder.md)
add canonical input conversion and detached frames. These components supply no
durable-runtime acceptance.

The [planning brief](program/M2-planning-brief.md) retains the broader sequence;
the [admitted private identity owner refinement](milestones/M2-bootstrap-control-plane/live-identity-owner-v1.md)
defines the next lifetime integration and its required fault evidence. Its
[observation-plan component](testing/M2-local-identity-components.md#observation-plan-boundary-follow-up)
implements pure query/byte comparisons only.
[Dated research](program/M2-durable-identity-research.md) retains its historical
candidate evidence. M1 acceptance and the deferred AWS/performance gates remain open.
