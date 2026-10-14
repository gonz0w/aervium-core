# Dependency Policy

## Runtime dependency budget

Prefer:

1. OS base feature.
2. Go standard library.
3. Tiny focused library.
4. Native BSD daemon/service with a clear operational boundary.
5. Larger framework only with explicit ADR.

## Required review questions

For every new runtime dependency:

- What single problem does it solve?
- Why is standard library/base OS insufficient?
- Is it maintained and released predictably?
- Does it run natively on required BSD targets?
- What is its transitive dependency cost?
- What is the license?
- What is the security history/process?
- How do we upgrade it?
- How do we remove/replace it?
- Does it quietly introduce Linux/container assumptions?

## Development dependencies

Developer/CI tools may be heavier than runtime components, but should still be pinned, auditable, and replaceable. Prefer standalone tools over entire application ecosystems.

## Automated updates

Use Dependabot (or a chosen equivalent) for:

- Go modules;
- GitHub Actions;
- other supported manifest types.

Automated PRs do not bypass tests/review.

## License policy

The project license is BSD-3-Clause. Every runtime dependency must record its SPDX license, purpose, BSD support, and maintainer before adoption. New or ambiguous licenses require an explicit review; the project does not assume every permissive or copyleft license is compatible with every distribution. Dependency review checks vulnerabilities when the repository subscription supports it. License evaluation remains a documented review gate until a vetted automated policy is adopted.

The [dated cross-repository Python tooling review](python-tooling-review-2026-10-13.md)
records current artifacts, import/input boundaries and a proposed bounded advisory
disposition under Core #76. The advisory, vendor metadata differences, unexecuted
native/delegated paths and builder-upkeep gate remain visible. GitHub owns live
review status; this record changes no interpreter pin or scanner policy.

The proposed [disposable catalog builder upkeep](native-builder-upkeep-v1.md)
and [Test Design](native-builder-upkeep-test-design-v1.md) separate a minimal local
guest preparation profile from full native product/CLI/hosted interpreter paths.
The [source review](../testing/native-builder-source-review-2026-10-13.md) identifies
hosted helper verification after initial execution. No hosted resumption or guest
upkeep implementation is admitted by source checks alone; exact package graph,
artifact, before/after audit and teardown evidence remain required.
