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
- independent approvals once a distinct reviewer joins; maintainer review and merge during the solo phase;
- CODEOWNERS ownership; require independent CODEOWNERS review when a distinct reviewer joins;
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

## Bootstrap identity and source headers

Locally created contributor commits use verified SSH signatures. All release
tags continue to use verified SSH signatures.
Canonical squash commits created by GitHub use GitHub's verified signature.
Preserve contributor and final-author DCO trailers in every canonical squash
commit. Required checks, PR review and branch protections remain mandatory; no
bypass is authorized.

Git configuration
is per clone; install the maintainer's signing public key through GitHub Settings
and load its private key into the local agent. Private keys stay outside the repo.
DCO trailers are required in addition to signatures, including on squash commits.

The project license is BSD-3-Clause. New source files use an SPDX-License-Identifier
header where the file format permits; preserve third-party notices and identify
generated code's inputs rather than overwriting upstream copyright statements.

## Initial solo-maintainer review policy

The sole maintainer is @gonz0w. Every change after initial bootstrap uses a pull
request, must pass required CI, and must resolve review conversations. Agents
leave PRs open for the maintainer to review and merge. The maintainer's deliberate
merge is the approval step while PRs are authored under the same GitHub account.
GitHub does not permit a PR author to submit an approving review on their own PR.

Required approving-review count is zero and required CODEOWNERS review is off
during this documented solo phase. CODEOWNERS still identifies ownership. There
is no automatic merge or blanket bypass. Require at least one independent
approval and CODEOWNERS review once a distinct reviewer joins; raise the count
for security-sensitive work when the team permits it.

When squash-merging, preserve contributor DCO trailers and include the final
maintainer author's `Signed-off-by` trailer in the squash commit message. The
PR body includes that trailer for these bootstrap follow-up changes.

## Live work tracking

Use the [GitHub workflow](github-workflow.md) for issue-driven pickup, cross-repository
relationships and manual Project status synchronization. This preserves the signed
DCO, Conventional Commit, release-tag and solo-review standards above.
