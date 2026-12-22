# Conformance task context

Read [root instructions](../../../AGENTS.md), [root policy](../../../PROJECT.md)
and this component's [instructions](../../AGENTS.md) before work. Local paths
resolve from `conformance/`; root aggregates run from the combined root.

`make check lint test secrets go-quality` describes the component's full work,
including product/subprocess execution. Root `make monorepo-full` covers all
three modules; a component pass alone cannot qualify the combined candidate.
Run root `make hooks` once. Keep the existing module path, independent public API
assertions and expected results; do not import Core internals or share its oracle.

Existing [tracking](github-workflow.md), designs and historical source receipts
retain their original IDs and acceptance. The root native workflow remains
Core-only, nested workflows are inactive, and combined commit/prefix/tree source
qualification is required before native cutover. Source preparation grants no
runner, VM, download, native or publication authority.

## Backlog delivery

Use the [shared delivery standard and WIP limits](../../../docs/engineering/agent-tasks.md#backlog-delivery)
and the component checks above. The Aervium lead tracks Conformance adoption in [#373](https://github.com/gonz0w/aervium-core/issues/373).
After durable provisioning and public adapter integration, exercise the 23
operations through the public API and check retained identity after a clean
restart and under competing authority. Keep expected results independent of
Core. The operator gate owns separate recovery and resource evidence on the
admitted native fixture. [Public compatibility #371](https://github.com/gonz0w/aervium-core/issues/371)
and [operator qualification #372](https://github.com/gonz0w/aervium-core/issues/372)
