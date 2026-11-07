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

The [dated Python tooling inventory](python-tooling-review-2026-10-13.md)
under Conformance #133 supplies source/artifact/import/input evidence to Core #76.
It proposes no pin change or scanner suppression and grants no native/runtime
acceptance. GitHub owns live review status and dependencies.
