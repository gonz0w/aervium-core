# M0 bootstrap status

Status: foundation configured; awaiting maintainer review of the bootstrap PRs.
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
- Initial GitHub `repo-hygiene` checks passed in all three repositories. PR-title
  and contributor-author DCO checks are configured and will be verified on the
  bootstrap follow-up PRs.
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
  blocked on M0. Its manifest is prepared; reference pins are refreshed at entry.

## Remaining gates and limitations

- The maintainer reviews the bootstrap follow-up PRs and adopts the documented
  process, test-level/conformance-level, dependency, and release baseline.
- Observe passing PR-title and DCO checks on all three follow-up PRs before merge.
- GitHub's dependency-review API returned HTTP 403 for the private repository.
  `DEPENDENCY_REVIEW_ENABLED=false` keeps the unavailable action disabled.
  Dependabot and manual dependency/license review remain active; do not claim
  dependency review is an enforced automated gate until capability is confirmed.
- Repository-native secret scanning/push protection has not been enabled; Gitleaks
  runs locally and in CI. No paid security subscription was purchased or enabled.
- Physical lab access/hardware, AWS reference resources, product binaries, release
  attestations, and SBOM generation belong to the relevant later milestone gates.

M0 exits after applicable checks pass and the maintainer reviews and merges these
PRs. M1 starts with research; production implementation still needs its own
approved PRD, EDD, and Test Design Document.
