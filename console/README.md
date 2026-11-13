# Aervium Console

This component lives in `console/` inside the combined repository. Start with
[root README](../README.md), [root contributing](../CONTRIBUTING.md), and
[component guidance](CONTRIBUTING.md). Run component-local commands from
`console/`; use root `make monorepo-source` or execution-gated
`make monorepo-full` for combined acceptance. Install hooks only once with
`make hooks` from root. Nested GitHub metadata is [inert source](.github/README.md).
Historical receipts retain their original inputs and qualify no new cutover.

Live work: [shared private Project](https://github.com/users/gonz0w/projects/4),
[stable roadmap index](docs/milestones/github-roadmap-index.md) and
[GitHub workflow](docs/engineering/github-workflow.md).

Formerly BSD Cloud. See the [rename guide](https://github.com/gonz0w/aervium-core/blob/main/docs/engineering/aervium-rename.md)
for the repository and local CI transition.

Independent Web Console for Aervium.

**Stack:** Go + server-rendered HTML5 + hand-authored CSS + HTMX.  
**Boundary:** API client only. No direct database, hypervisor, storage, or control-plane access.

## Product goal

An experienced AWS user should know where to look for common resources and actions with minimal retraining, while the product remains simpler and lighter than the AWS Console.

## Deployment goal

The Console is one of Aervium's first dogfood workloads and should be provisioned onto Aervium through the same public APIs/Terraform flows customers use.

**Current phase:** [C0.1 protected sign-in/caller identity](docs/milestones/C0/IDENTITY-BETA.md)
and explicit IAM [user](docs/milestones/C0/IAM-USER.md)/
[role](docs/milestones/C0/IAM-ROLE.md) lookup and bounded
[IAM user/role lists](docs/milestones/C0/IAM-LISTS.md) source.
Temporary scoped role credentials are the approved beta entry; SSO/MFA integration
is post beta. Public STS GetCallerIdentity and an optional explicit-name IAM
GetUser/GetRole and ListUsers/ListRoles metadata reads are implemented. Lists use
explicit path prefixes, one page per action and single-use session-owned handles,
and each row offers an explicit [metadata-read form](docs/milestones/C0/IAM-ROW-LOOKUP.md)
through the existing protected lookup. Role trust documents are validated
and discarded; trust-policy inspection and role issuance remain deferred. HTMX, browser/native/resource qualification and deployment remain open. This is
portable source, not an accepted production UI or a deployed beta.

## Foundation checks

The [disposable Git fixture regression](docs/testing/foundation-git-fixtures.md)
checks strict cleanup without background maintenance writers.

Development tools install inside the ignored `.tools/` directory. Python 3.14.7
is pinned for CI; PyYAML, actionlint, ShellCheck, and Gitleaks have version and checksum pins.

```sh
make tools
make check lint test secrets
make go-race go-fuzz
```

See [bootstrap status](docs/engineering/bootstrap-status.md) for outstanding M0 gates.
Go 1.27.3 is checksum pinned in `tools/go-artifacts.json`; the runtime has
no module dependencies or script assets. [Support boundaries](docs/compatibility/c0-identity.md)
separate portable behavior from missing browser/native evidence.

## License

[BSD-3-Clause](LICENSE).

The [dated Python tooling inventory](docs/engineering/python-tooling-review-2026-10-13.md)
under Console #22 supplies source/artifact/import/input evidence to Core #76.
It proposes no pin change or scanner suppression and grants no native/runtime
acceptance. GitHub owns live review status and dependencies.

## Development method

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and [contribution guide](CONTRIBUTING.md).
The existing GitHub workflow owns live work; product/platform requirements,
verification and operational authority remain local to Aervium Console.

Current combined source toolchain: [Go 1.27.4 prerequisite](../docs/engineering/go-1.27.4-security-review.md).
Older patch review records above are historical, not current release acceptance.
