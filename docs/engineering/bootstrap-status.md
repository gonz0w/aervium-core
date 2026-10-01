# M0 bootstrap status

Status: in progress. No production implementation is authorized by this file.

Confirmed decisions on 2026-10-01:

- GitHub owner: `gonz0w`; all three repositories remain private.
- Names: `bsdcloud-core`, `bsdcloud-console`, `bsdcloud-conformance`.
- License: BSD-3-Clause.
- Security and conduct reports: admin@fungalo.co.
- CODEOWNERS: @gonz0w initially.

Prepared locally:

- License, contribution, security, conduct, design and testing policies.
- Full-tree hygiene checks, strict YAML parsing, immutable action pins.
- Local commit hooks and PR checks for DCO sign-offs.
- Checksum-pinned development tools, Gitleaks secret scanning, and regression tests.
- Dependency-review workflow, disabled because GitHub returned HTTP 403 for its API.
- Private GitHub repositories created; squash-only merges and branch cleanup configured.
- Read-only Actions defaults; workflows cannot approve pull-request reviews.
- Dependabot alerts/security updates enabled; 24 issue labels and M0/M1 milestones created.
- Manual native BSD shell smoke workflow and lab evidence path documented.

Outstanding gates:

- Signed initial history and signed-tag identity setup.
- GitHub upload and observed passing initial workflows.
- Enforced main protections and verified initial required status checks.
- A review policy that can operate with the actual maintainer team.
- Maintainer review of the process/test/release baseline.
- M1 research issue and pinned reference manifest.

A passing local check is not evidence of configured GitHub protections or native
BSD runtime correctness. M0 stays open until those applicable gates are resolved.
