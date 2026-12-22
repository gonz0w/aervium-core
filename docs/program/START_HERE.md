# Aervium program guide

Aervium aims to host its own Console on BSD infrastructure provisioned
through the same APIs that customers use. The first developer workflow
exercises identity. [Start with the local demo](../getting-started.md)
or [browse the documentation](../README.md).

## Understand the plan

1. Read the [project plan](PROJECT_PLAN.md) for the intended product and the [architecture overview](../architecture/README.md) for the implemented request path.
2. Compare the [development milestones](../milestones/README.md) with the [dependency map](../milestones/DEPENDENCY_MAP.md) before treating a planned service as available.
3. Follow the [design and evidence process](../process/document-lifecycle.md) when proposing new behavior.

## Find the source

[PR #336](https://github.com/gonz0w/aervium-core/pull/336) brought Core,
[Console](../../console/README.md) and [Conformance](../../conformance/README.md)
into one repository. The [layout decision](REPOSITORY_STRATEGY.md) preserves
the API and test boundaries between modules. [Issue #335](https://github.com/gonz0w/aervium-core/issues/335)
tracks remaining native cutover work.

The [original October 2026 planning introduction](https://github.com/gonz0w/aervium-core/blob/449b145725fe3fa22ae024e62143c0abff2bb31d/docs/program/START_HERE.md)
describes the earlier three-repository layout. Use the [current development
guide](../engineering/development.md) for a new checkout.
