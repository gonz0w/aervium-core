# Git Workflow and Commit Standard

## Branching model

Use **trunk-based development**:

- `main` is always releasable.
- no long-lived `develop` branch;
- short-lived topic branches;
- all changes enter through pull requests;
- squash merge by default to keep a linear, intentional history;
- delete merged branches.

## Commit/PR format

Use Conventional-Commit-style titles:

```text
<type>(<scope>): <imperative summary>
```

Approved types:

- `feat`
- `fix`
- `docs`
- `test`
- `refactor`
- `perf`
- `build`
- `ci`
- `chore`
- `revert`

Example scopes:

`iam`, `api`, `network`, `compute`, `volume`, `s3`, `edge`, `dns`, `lb`, `console`, `conformance`, `docs`, `release`.

Examples:

```text
feat(iam): add STS session token validation
fix(volume): fence stale owner before writable reattach
test(ec2): cover stop-start host relocation workflow
docs(vpc): record security-group state model
```

## Commit quality

The canonical squash commit should describe one coherent change. The PR body captures:

- why;
- what changed;
- how tested;
- compatibility impact;
- security/risk impact;
- migration/rollback impact;
- documentation changes.

Avoid “misc fixes”, “WIP”, “updates”, or giant unrelated changes.

## Signatures and DCO

Recommended policy:

- protected `main` contains verified/signed canonical commits;
- release tags are signed;
- contributors use DCO `Signed-off-by` trailers;
- squash merge ensures the final project history remains clean even if contributor branch history is exploratory.

## GitHub ruleset for `main`

Configure a repository ruleset to require:

- pull request before merge;
- required approvals (increase for security-sensitive paths);
- CODEOWNERS review for owned areas;
- all required status checks;
- conversation resolution;
- linear history;
- signed commits on protected history;
- no force pushes;
- no deletions;
- no bypass except tightly controlled break-glass maintainers;
- code/security scanning gates where available.

Enable merge queue only if repository concurrency makes it beneficial; do not add process machinery before needed.

## Release tags

- SemVer-style tags per repository: `vMAJOR.MINOR.PATCH`.
- Pre-1.0 releases may change quickly but still document breaking behavior.
- Annotated, verified/signed tags.
- Release notes include compatibility matrix changes, migrations, security notes, known limitations, and rollback instructions.
