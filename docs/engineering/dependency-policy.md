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

## PyYAML development parser review, 2026-11-29

Core, Console and Conformance use PyYAML in their repository configuration
checks. The 6.0.4 release requires Python 3.10 or later, retains the MIT
license, and declares no Python package dependencies. The release updates the
bundled LibYAML to 0.2.6 and corrects YAML merge-key expansion.
[Upstream release notes](https://github.com/yaml/pyyaml/releases/tag/6.0.4)

All three requirements files contain the same 75 release digests. On macOS
arm64, the existing Python 3.14.7 installation selected the cp314 wheel with
SHA-256 `7335809813ec838d9cd334b1744cda33deb141c9ef23a9c0df371c37980d3851`.
Each component installed that wheel offline in a fresh environment with binary
and hash enforcement. All 23 payload and metadata files outside RECORD matched
the wheel in each installation. The release's other distributions were checked
against index hashes only. [PyPI release files](https://pypi.org/project/PyYAML/6.0.4/#files)

The 34 foundation tests passed, including duplicate YAML key rejection in each
component. The October interpreter inventory describes the 6.0.3 environments
examined at the time. The separate interpreter advisory remains open under
[Core #76](https://github.com/gonz0w/aervium-core/issues/76).

## PyYAML development parser review, 2026-12-30

[Core #450](https://github.com/gonz0w/aervium-core/pull/450),
[Console #451](https://github.com/gonz0w/aervium-core/pull/451) and
[Conformance #452](https://github.com/gonz0w/aervium-core/pull/452) propose
the same PyYAML 6.0.5 development pin. The [release notes](https://github.com/yaml/pyyaml/releases/tag/6.0.5)
describe fixes for merge keys and a limit on base-60 integer parsing.
All three repository checkers derive their strict loaders from SafeLoader.
The MIT-licensed release requires Python 3.10 or newer and declares no
additional Python dependencies.

The three requirements files are byte-identical. Their 75 distinct SHA-256
digests match the complete [release index](https://pypi.org/pypi/PyYAML/6.0.5/json).
On macOS arm64 with Python 3.14.7, the selected wheel was
`pyyaml-6.0.5-cp314-cp314-macosx_11_0_arm64.whl` with SHA-256
`cc7d000b00dad317f2a7498e5a1dad502aab02e1e174e6bd209e9c7b4eaece4b`.
Each component installed it in a separate environment using its own
requirements file and pip's offline, binary-only, hash-enforced mode.
In every environment all 23 wheel files outside RECORD matched byte for
byte and the duplicate permissions key test passed. Other distributions
were checked against index metadata only. This change affects development
tools and leaves the separate interpreter review in [#76](https://github.com/gonz0w/aervium-core/issues/76) open.
