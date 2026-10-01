# BSD Cloud Core

AWS API-compatible cloud control plane and BSD-native infrastructure orchestration.

**Current phase:** M1 implementation. M0 exited and the M1 design was approved on 2026-10-01. The first executable slice is a loopback TLS, signed developer identity probe.

## Responsibilities

- AWS-compatible public API layer.
- IAM/STS and authorization.
- resource/common model.
- controllers/jobs.
- FreeBSD/OpenBSD agents.
- Admin API.
- service integrations.

## Design

See `docs/` and the program foundation package.

The [approved M1 design](docs/milestones/M1-compatibility-identity/README.md)
defines the full milestone. The first slice implements authenticated STS
`GetCallerIdentity`; IAM state and AssumeRole follow in later PRs.

## Development

```sh
make tools go-tools hooks
make check lint test secrets go-quality
make go-build
bin/bsdcloud-dev
```

The process prints endpoint metadata and an owner-only temporary bundle path.
[Run the independent SDK probe](docs/testing/developer-identity-probe.md) using
that path. The [support matrix](docs/compatibility/M1-identity-probe.md) records
current evidence and limitations.

## Foundation checks

Development tools install inside the ignored `.tools/` directory. Python 3.14.7
is pinned for CI; PyYAML, actionlint, ShellCheck, and Gitleaks have version and checksum pins.

```sh
make tools
make hooks
make check lint test secrets
```

See [bootstrap status](docs/engineering/bootstrap-status.md) for M0 closure evidence and current limitations.

## License

[BSD-3-Clause](LICENSE).
