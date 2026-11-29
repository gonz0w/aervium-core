# Agent task context for aervium-core

Read root AGENTS.md and PROJECT.md before component instructions. This packet's
local command paths resolve from `.`. Root `make monorepo-source`,
`make monorepo-precommit` and execution-gated `make monorepo-full` cover all three
modules. Install only root hooks; retain each module path, Console API-only and
independent Conformance assertions. Local commands below do not qualify the
combined candidate. Historical source/native evidence keeps its original scope.

Use the [shared compact task packet](https://github.com/gonz0w/suite-standards/blob/e9653b677a3b295d5a7c2d507f86cdc3805bd94e/docs/task-packets.md)
from immutable Suite-Standards revision `e9653b677a3b295d5a7c2d507f86cdc3805bd94e`.
This advisory pointer leaves existing standards manifests/pins and stronger local
instructions, reviews and acceptance gates unchanged.

## Local path and command index

- Scope the packet to `cmd/`, `internal/`, `tools/tests/`, `docs/milestones/` and `docs/testing/`. Read the applicable
  instructions and relevant design sections; do not load all sibling documentation.
- Run commands from this repository root using the pinned development tools.
  The required combined full command is `make monorepo-full`; Core-local foundation
  remains `make check lint test secrets`. See `Makefile`,
  `README.md` and `CONTRIBUTING.md` for setup and required final checks.
- `make go-build`; Go quality/focused commands and their base/head inputs are defined in `Makefile` and `.github/workflows/repository.yml`.
- FreeBSD/OpenBSD native, SDK/operator, recovery and production capacity gates remain distinct; AWS reference/performance work stays deferred.

Naming a command does not authorize native effects, downloads, credentials or
retries. Record exact commands actually run, tested base/head/tree, outcomes and
remaining blocked/not-run gates. Keep dirty work, active owners and failed evidence
intact; a focused source check does not replace a required final gate.

## Backlog delivery

Use [the delivery standard](https://github.com/gonz0w/suite-standards/blob/4aeb70ae4d7423c4ae7d52c025f94af4fb53ff22/docs/backlog-delivery.md)
and [rollout](https://github.com/gonz0w/suite-standards/blob/4aeb70ae4d7423c4ae7d52c025f94af4fb53ff22/docs/backlog-delivery-rollout.md)
at immutable Suite-Standards revision `4aeb70ae4d7423c4ae7d52c025f94af4fb53ff22`.
The Aervium lead owns adoption in the combined repository. Core tracks the
shared rules in [#317](https://github.com/gonz0w/aervium-core/issues/317).
The [Console](../../console/docs/engineering/agent-tasks.md#backlog-delivery)
and [Conformance](../../conformance/docs/engineering/agent-tasks.md#backlog-delivery)
task packets identify each consumer's issue, checks and acceptance.

The first durable identity slice covers explicit install, provision, start,
public API use and clean restart with the same identity. Catalog qualification
under #110 and #316 supplies evidence for provisioning and public adapter
integration under #113 and #114. Backup, restore, rotation and upgrade remain
broader M2 obligations under #116–#119.
[Durable identity acceptance #105](https://github.com/gonz0w/aervium-core/issues/105)

Count at most two active batches across the repository and one per implementer.
Blocked work and work in Review count. Related issues delivering one outcome
count once. Record inherited work, its owner and next action in #317 before
pulling another feature. The October 23 exception expired. Record the owner,
reason and review date of any approved exception in its issue.

Use the issues and shared Project for current priority and status. Ready work
has an owner, scoped outcome, admitted design, resolved prerequisites and a
verification plan. Mark a story Done after its observable acceptance, required
checks, review and integration. Record remaining native or release acceptance
on its owning gate. The root command index above applies to all three components.
