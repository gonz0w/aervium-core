# Aervium

Aervium is a cloud control plane for FreeBSD and OpenBSD. Its goal is to let
you use familiar AWS clients against infrastructure you operate. The first
working service is identity. You can create a user, grant permissions, assume
a role and check who the client is acting as, all on loopback.

**Developer preview** · [Get started](docs/getting-started.md) · [Documentation](docs/README.md) · [Supported operations](docs/milestones/M1-compatibility-identity/operation-scope.md#exact-request-subset) · [Contribute](CONTRIBUTING.md)

## Current capabilities

The [M1 identity milestone](https://github.com/gonz0w/aervium-core/issues/1)
covers **23 operations** across Identity and Access Management (IAM) and
Security Token Service (STS). The developer server runs one account in memory.
Restarting it discards the account state, sessions and local certificate trust.

[M2 durable identity and bootstrap](docs/milestones/M2-bootstrap-control-plane/README.md)
are in development. The persistent service is disabled pending native
verification. Compute, networking, storage and a self-hosted Console are
[planned](docs/milestones/ROADMAP.md). [Beta and release testing](https://github.com/gonz0w/aervium-core/issues/120)
remain open.

## Quickstart

**Try the identity API.** The [local demo](docs/getting-started.md#run-the-local-identity-demo)
builds the server and an independent Go SDK client from one checkout. The
client exercises a disposable account and the runner checks cleanup. You
do not need an AWS account.

**Explore without starting a service.** With Git access and the
[pinned Python](.python-version), run this from the directory where you keep
your projects. If you already have a checkout, run just the last command at
its root.

```sh
git clone https://github.com/gonz0w/aervium-core.git
cd aervium-core
python3 -B tools/check-schema-plan.py
```

Expect five schemas, 22 declarations and 150 matching installer steps.
The check reads files and executes no SQL. [See how it works and diagnose a mismatch](docs/getting-started.md#check-the-durable-installer-offline).

## One repository, three components

| Component | What it does | Start here |
| --- | --- | --- |
| [Core](cmd/aervium-dev/) | Serves the IAM and STS APIs and enforces authorization. | [Request flow](docs/architecture/README.md) |
| [Console](console/README.md) | Shows caller identity and permitted user and role metadata through public APIs. | [UI scope and limits](console/docs/compatibility/c0-identity.md) |
| [Conformance](conformance/README.md) | Checks public responses independently using the AWS SDK and raw HTTP. | [Operation coverage](conformance/docs/testing/M1-operation-traceability.md#all-23-operations) |

## Work on Aervium

With [the component tools prepared](docs/engineering/development.md), run
`make monorepo-source` at the root to check all three components. Each has
its own Go module. Root Go tests alone skip the other two.

[Engineering guide](CONTRIBUTING.md) · [Decisions](docs/adr/README.md) · [Test evidence](docs/testing/README.md) · [Issue tracker](https://github.com/gonz0w/aervium-core/issues) · [Report a security concern](SECURITY.md) · [BSD 3-Clause license](LICENSE)
