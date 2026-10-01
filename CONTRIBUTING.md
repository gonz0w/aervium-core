# Contributing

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

Small, coherent PRs are preferred over large mixed changes.

## Tests

Every bug fix adds a regression test unless the PR explicitly documents why that is impossible. New supported behavior must satisfy the active TDD.

## Dependencies

Do not add runtime dependencies casually. Follow the dependency policy and add an ADR when a dependency changes architecture or operations.

## Commits

Use DCO sign-off (`git commit -s`). The project uses squash merge by default; the PR title becomes the canonical commit summary.
