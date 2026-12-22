# Aervium Console

The Console is a server-rendered Go client for Aervium. Sign in with temporary
role credentials to see the current caller. When the operator configures IAM,
you can also look up users and roles by name or browse one page at a time.

**Development preview.** The implemented pages use HTML forms and CSS without
client-side scripts. Browser, accessibility, native integration and deployment
testing remain open. [Console scope](docs/compatibility/c0-identity.md) lists
the exact limits.

## What a user can do

| Task | API | Details |
| --- | --- | --- |
| Confirm the account and assumed role | STS `GetCallerIdentity` | [Sign-in and session lifecycle](docs/milestones/C0/IDENTITY-BETA.md) |
| Look up a user or role | IAM `GetUser` or `GetRole` | [User metadata](docs/milestones/C0/IAM-USER.md) · [Role metadata](docs/milestones/C0/IAM-ROLE.md) |
| Browse by path prefix | IAM `ListUsers` or `ListRoles` | [Paging limits](docs/milestones/C0/IAM-LISTS.md) · [Open a row](docs/milestones/C0/IAM-ROW-LOOKUP.md) |

Core authorizes every request. Selecting a row makes a new lookup, so a user
can have permission to list roles and still be denied role details. The
Console discards trust documents after validation. It cannot issue credentials,
edit policies or mutate resources.

## Configuration

The [Console command](cmd/aervium-console/) requires `-config` with an
operator-owned file. Configure the HTTPS origin, listener, account,
environment, STS origin and certificate paths. The optional `iam_origin`
enables IAM reads. See the [field and trust requirements](docs/compatibility/c0-identity.md)
before preparing a file. Keep user credentials out of configuration.

The [local identity demo](../docs/getting-started.md#run-the-local-identity-demo)
runs Core and its test client. It does not start the Console or produce a
Console sign-in profile.

## Development

Follow the [root setup guide](../docs/engineering/development.md). The Console
has a [separate Go module](go.mod) and accesses Core only through APIs.
From the repository root, `make -C console check lint secrets` checks Console
source with prepared tools. Use `make monorepo-source` for all components.

- [Console design](docs/milestones/C0/EDD.md) and [test plan](docs/milestones/C0/TDD.md)
- [Component contribution rules](CONTRIBUTING.md) and [project policy](PROJECT.md)
- [Evidence and historical sources](../docs/testing/README.md) · [Roadmap](docs/milestones/github-roadmap-index.md)
- [Aervium](../README.md) · [Documentation](../docs/README.md) · [License](LICENSE)
