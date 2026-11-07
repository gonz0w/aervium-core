# Contributing

The combined repository is governed by root policy and one root hook. Read affected component project policies as well as root policy.
Core lives at `.`, Console at `console/`, and Conformance at `conformance/`.
From root, run `make hooks` once and `make monorepo-source` with already prepared
component tools. `make monorepo-precommit` is the root hook's source/secret gate.
The required full route is root `make monorepo-full`, admitted separately because
it runs product and subprocess fixtures. Component-local commands below retain
their local meanings and cannot establish combined acceptance. Do not install a
component hook or assume root Go tests include child modules. See
[verification](docs/policy/verification.md) and
[local checks](docs/engineering/local-ci.md). Source preparation, local
checkpoints and old bootstrap receipts grant no publication, native or merge
permission. Keep historical tracker URLs/evidence and all remaining gates.

Follow the canonical [execution policy](docs/policy/execution.md#current-execution-boundary)
when selecting check hosts, affected target-OS coverage and required gates.

Use the pinned [method](.agent-temper/METHOD.md) with
[local project policy](PROJECT.md) and the existing workflow below. Its bounded
work, persistent decisions and reader-oriented documentation requirements apply
alongside local contracts; PROJECT selects Codex routing. GitHub and strict-test-first
profiles remain inactive; no new tracker is activated.

Thank you for contributing.

## Before opening code changes

1. Read `AGENTS.md` and the relevant architecture/process docs.
2. Confirm the active milestone permits the change.
3. For new behavior, ensure an approved PRD/EDD/TDD exists or the change is an approved spike.
4. Open/associate an issue for non-trivial changes.

## Pull requests

Use a short-lived branch and a Conventional-Commit-style PR title.

PRs must explain:

- why the change is needed;
- what changed;
- tests run/added;
- compatibility impact;
- security/risk impact;
- migration/rollback impact;
- docs updated.

Prefer a complete, reviewable capability or integration outcome per PR. Group
related approved components, normal/fault integration tests, documentation and
evidence in the same delivery. A PR may satisfy multiple bounded issues; describe
the result and evidence for each. Split for repository boundaries, required design
admission, independently risky migrations/security changes, or actual blockers.
Keep unrelated changes separate. Use focused checks during iteration and required
checks on the final candidate, preserving the existing CI selector and gates.

## Tests

Every bug fix adds a regression test unless the PR explicitly documents why that is impossible. New supported behavior must satisfy the active TDD.

## Dependencies

Do not add runtime dependencies casually. Follow the dependency policy and add an ADR when a dependency changes architecture or operations.

## Commits

Use verified signatures and DCO sign-off (`git commit -S -s`). The project uses squash merge by default; the PR title becomes the canonical commit summary.

## Issue-driven pickup and evidence

Read [the GitHub workflow](docs/engineering/github-workflow.md) and
[stable roadmap index](docs/milestones/github-roadmap-index.md). Inspect existing
PRs and unblocked Ready issues before creating work. Reuse trackers, respect native
parent/blocker edges, and read approved requirement/design contracts before product
implementation. Research must remain bounded until adopted by reviewed design.

Manually synchronize one workflow status label, priority, milestone and Project
Status/Phase/Priority on pickup, PR opening, validation and closure. Use fully
qualified Refs for broader gates; Closes only when every specific issue criterion
is satisfied. Merged components do not close native/integration/browser/performance
or release gates. Preserve failed/skipped/historical evidence and exact revisions.

Use Conventional Commit summaries and `git commit -S -s`; preserve contributor and
final-author DCO trailers in signed canonical history. Run required repository
checks and relevant focused verification. Leave PRs open for @gonz0w review/merge.
AWS comparison and dedicated AMD64 performance remain explicitly deferred; do not
perform setup/execution on their behalf while deferred.
