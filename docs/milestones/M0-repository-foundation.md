# M0 — Repository and Engineering Foundation

**Goal:** Complete the project scaffolding and governance before product code.

## Workstreams

### M0.1 Project identity and legal

- Decide project/organization names.
- License decision: BSD-3-Clause, selected by the maintainer on 2026-10-01.
- Add LICENSE after decision.
- Establish copyright/header policy.
- Add Code of Conduct.

### M0.2 Repositories

Create:

- `aervium-core`
- `aervium-console`
- `aervium-conformance`

Enable Issues/Discussions only where they serve a clear purpose.

### M0.3 Rulesets and review

For `main`:

- PR required.
- solo phase: maintainer reviews and merges after required CI; require one independent approval when a reviewer joins, then two for sensitive paths when team size permits.
- CODEOWNERS ownership; required CODEOWNERS review begins when a distinct reviewer joins.
- required status checks.
- conversation resolution.
- linear history.
- signed canonical commits.
- block force push/delete.
- tightly controlled bypass.

### M0.4 Git/commit conventions

- trunk-based workflow.
- squash merge default.
- Conventional-Commit-style PR titles.
- DCO sign-off.
- signed release tags.
- documented scopes/types.

### M0.5 Documentation

- project charter/principles.
- roadmap/dependency map.
- documentation lifecycle.
- research process.
- PRD/EDD/TDD/ADR/Spike templates.
- `AGENTS.md` instructions.
- architecture baseline.

### M0.6 CI foundation

Initial checks can run before product code:

- repository hygiene script.
- PR title check.
- docs/config sanity.
- secret/dependency/security features enabled.
- Dependabot for GitHub Actions.
- OpenSSF Scorecard scheduled once public.

Pin external actions to immutable SHAs when enabling workflows.

### M0.7 Test architecture

- create conformance repo.
- approve compatibility levels C0–C4.
- approve test environment model E0–E5.
- approve TDD template and test-ID convention.
- define AWS reference account safety/cost policy.
- define lab topology requirements without purchasing/building everything yet.

### M0.8 Security/supply chain

- SECURITY.md and private disclosure path.
- least-privilege Actions token defaults.
- dependency review.
- secret scanning/push protection where available.
- artifact/SBOM/provenance release policy.
- dependency/license policy.

### M0.9 Project management taxonomy

Use the [GitHub workflow](../engineering/github-workflow.md) taxonomy and
[stable roadmap index](github-roadmap-index.md). Existing useful kind/area labels
remain; each live issue has exactly one workflow status and a canonical priority.
Repository milestones correspond to the existing M0–M16 capability phases.

## Exit criteria

The observable foundation exit criteria are:

- all three repos exist;
- license decision is resolved and license present;
- rulesets protect `main`;
- CODEOWNERS and PR template are active;
- required initial CI checks pass on all repos;
- security/dependency settings are enabled as applicable;
- docs/template structure is committed;
- TDD/test-level/conformance-level policy is approved;
- release/version policy is approved;
- the historical foundation review precedes product implementation;
- an M1 research/design handoff exists.

The maintainer merged the three bootstrap review PRs on 2026-10-01. See
[closure evidence](../engineering/bootstrap-status.md) for merge commits, passing
checks, and subscription-dependent security limitations.

## Suggested initial commit sequence

1. `docs: establish project charter and architecture baseline`
2. `docs: add milestone roadmap and dependency map`
3. `chore: add governance contribution and security policies`
4. `ci: add repository hygiene and dependency automation`
5. `docs: add PRD EDD TDD ADR and research templates`

This creates a readable history rather than one giant “initial commit.”

Live closure/status belongs to the [M0 gate and milestone links](github-roadmap-index.md).
