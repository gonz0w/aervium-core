# Milestones and release scope

A development milestone records what the maintainer accepted for further
work. A release needs its own candidate and test results.

| Milestone | Scope | Record |
| --- | --- | --- |
| M0 · Foundation | Repository and verification setup completed. | [Bootstrap record](../engineering/bootstrap-status.md) |
| M1 · Identity | The maintainer accepted the [23-operation developer scope](M1-compatibility-identity/README.md). | [Development acceptance](https://github.com/gonz0w/aervium-core/issues/1) |
| M2 · Bootstrap | Only the [durable identity and bootstrap slice](M2-bootstrap-control-plane/README.md) is active. | [First-slice criteria](https://github.com/gonz0w/aervium-core/issues/105) |

[Beta and release qualification](https://github.com/gonz0w/aervium-core/issues/120)
remain separate. Live AWS comparison and dedicated AMD64 performance testing
are deferred. No released operation or workflow compatibility level follows
from development acceptance.

## Find the right record

- [Roadmap](ROADMAP.md) and [dependency map](DEPENDENCY_MAP.md) explain the intended sequence and later services.
- [GitHub roadmap index](github-roadmap-index.md) links coordinating issues and milestones. The [shared project](https://github.com/users/gonz0w/projects/4) owns current priorities and dependencies.
- [Evidence guide](../testing/README.md) distinguishes current source, historical observations and unverified behavior.

Create a milestone directory when the milestone becomes active. Follow the
[document lifecycle](../process/document-lifecycle.md) for product requirements,
engineering design, test design and research. [Return to documentation](../README.md).
