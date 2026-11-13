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
Owner: Aervium lead; adoption and current reconciliation: [#317](https://github.com/gonz0w/aervium-core/issues/317).
Other standards/profile pins and stronger local obligations remain unchanged.

The MVP outcome is [#105](https://github.com/gonz0w/aervium-core/issues/105):
explicit install → provision → start → API use → clean restart with the same durable
identity. Existing source enabler [#316](https://github.com/gonz0w/aervium-core/issues/316)
serves native parent [#110](https://github.com/gonz0w/aervium-core/issues/110), not its
closure. Public adapter integration #113/#114, independent Conformance #371/#372
and Console design #376 retain their own acceptance and blockers. Backup, restore,
rotation and upgrade #116–#119 remain broader M2 release obligations; M8 Console
breadth and later milestones are not silently folded into this first slice.
Live order, readiness, owners and remaining acceptance belong in the linked issues
and Project, not a second checklist here.

WIP: at most 2 active batches per repository and 1 per implementer. Blocked and
Review count; coherent related issues count once. Reconcile inherited work in
#317 before another feature pull: durable integration #316/PR #318, M1 release
and fuzz acceptance #120/#18, Python tooling #76, workflow/native transition #319
and this existing delivery-adoption batch remain visible. The 2026-10-23 cap-four
exception has expired; this continuation does not renew it or make room for #322.
Finish or unblock existing work without resetting or relabeling it to manufacture
capacity. Any actual temporary exception needs its named owner, reason and review
date in the owning issue. Recheck WIP at handoff and whenever a blocker changes.

Ready requires the actual outcome, design, owner, dependencies and permitted checks;
Done requires the issue's observable acceptance and normal reviewed integration.
Use the command index above and current execution policy, including combined
source checks and the actual required final checks. Historical source-only check
holds are not current waivers. Record exact source/check/review/signature/DCO
evidence and missing gates; pointer adoption is not native or usable-product
acceptance. Preserve one canonical status label and the existing Project mapping,
with blocker, owner and next action in the issue.
