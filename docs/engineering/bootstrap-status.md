# M0 bootstrap status

Status: complete on 2026-10-01; the maintainer reviewed and merged all three
bootstrap PRs. M0 milestones are closed in all three repositories.
No production implementation is approved by this file.

## Confirmed decisions

On 2026-10-01 the maintainer selected:

- GitHub owner: `gonz0w`; all three repositories remain private.
- Names: `bsdcloud-core`, `bsdcloud-console`, `bsdcloud-conformance`.
- License: BSD-3-Clause.
- Confidential security and conduct reports: admin@fungalo.co.
- CODEOWNERS: @gonz0w initially.
- Solo review: agents leave PRs open; the maintainer reviews and merges after CI.
  GitHub prohibits approving reviews on one's own PR. Independent approval and
  required CODEOWNERS review begin when a distinct reviewer joins.

## Implemented and verified

- Separate private repositories, each with four signed, DCO-signed-off bootstrap
  commits. GitHub verified every initial branch head's signature.
- License, governance, contribution, security, conduct, design, research and testing
  policies; PRD/EDD/Test Design/ADR templates; no production service code.
- Complete-tree checks for whitespace, metadata, local links, secret patterns,
  strict YAML/JSON/TOML configuration, and immutable external action references.
- Checksum-pinned PyYAML 6.0.3, actionlint 1.7.11, ShellCheck 0.11.0, and Gitleaks
  8.30.1; isolated ignored `.tools/` installation.
- Nine foundation regression tests pass in each repo; local lint and Gitleaks pass.
- Initial GitHub `repo-hygiene` checks passed in all three repositories. The
  bootstrap follow-up PRs also passed `repo-hygiene`, `pr-title`, and `dco`; their
  signed heads were verified by GitHub. The canonical squash commits are also
  verified, retain DCO trailers, and passed post-merge `repo-hygiene`.
- Active main rulesets require PRs, signed commits, linear history, resolved
  conversations, and `repo-hygiene`, `pr-title`, and `dco` from GitHub Actions.
  Force pushes and deletion are blocked; no bypass actors are configured.
- Release tags matching `v*` cannot be updated or deleted. Signing tags remains
  a release-policy gate, not a claim that GitHub enforces tag signatures.
- Squash-only merges, automatic merged-branch cleanup, read-only Actions defaults,
  and disallowed workflow approvals.
- Dependabot alerts/security updates enabled; 24 project labels and M0/M1
  milestones created in each repository.
- Core's [native smoke run](https://github.com/gonz0w/bsdcloud-core/actions/runs/36879331907)
  passed on FreeBSD 15.1 and OpenBSD 7.9. This proves native shell/hook behavior
  only; [lab requirements](../testing/lab-gate.md) define later product gates.
- [M1 research issue](https://github.com/gonz0w/bsdcloud-core/issues/1) is ready and
  unblocked. Its [initial reference snapshot](../research/M1-compatibility-identity/manifest.md)
  is captured; research and design remain in progress.

## Maintainer review and closure

| Repository | Merged review | Canonical commit |
|---|---|---|
| Core | [PR #2](https://github.com/gonz0w/bsdcloud-core/pull/2) | `f3d1d33a39d2fe61ac79a7d3e8d0949921497739` |
| Console | [PR #1](https://github.com/gonz0w/bsdcloud-console/pull/1) | `bfbc526e136c2b8d9ea6088df40b3b8d357b8c62` |
| Conformance | [PR #1](https://github.com/gonz0w/bsdcloud-conformance/pull/1) | `797a9b35e8ad69487ca5874860ffc6ea131efece` |

These merges adopt the documented process, test and conformance levels,
dependency policy, and release baseline. This central closure record supersedes
the pre-review status snapshots in the Console and Conformance repositories.

## Current limitations
- GitHub's dependency-review API returned HTTP 403 for the private repository.
  `DEPENDENCY_REVIEW_ENABLED=false` keeps the unavailable action disabled.
  Dependabot and manual dependency/license review remain active; do not claim
  dependency review is an enforced automated gate until capability is confirmed.
- Repository-native secret scanning/push protection has not been enabled; Gitleaks
  runs locally and in CI. No paid security subscription was purchased or enabled.
- Physical lab access/hardware, AWS reference resources, product binaries, release
  attestations, and SBOM generation belong to the relevant later milestone gates.

M0 has exited. M1 starts with research; production implementation still needs its own
approved PRD, EDD, and Test Design Document.
