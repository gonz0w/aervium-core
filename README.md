# BSD Cloud Core

AWS API-compatible cloud control plane and BSD-native infrastructure orchestration.

**Current phase:** M1 compatibility and identity research. M0 exited on 2026-10-01. Production service implementation requires approved M1 PRD/EDD/TDD documents.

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

## Development

```sh
make hooks
make check
```

Product build/test commands are added when M1 implementation begins.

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
