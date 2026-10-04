# BSD Cloud Core

AWS API-compatible cloud control plane and BSD-native infrastructure orchestration.

**Current phase:** M1 implementation. M0 exited and the M1 design was approved on 2026-10-01. The developer process supports users, roles, access keys, trust/inline policies and temporary STS sessions over loopback TLS.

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
defines the full milestone. Steps 1–3 implement all 23 scoped IAM/STS operations, including `AssumeRole`. Local operator health/counters and diagnostic redaction checks are implemented. The merged candidates passed the full native BSD SDK/operator lane on 2026-10-03; the [reviewed evidence](docs/testing/M1-native-evidence-2026-10-03.md) identifies exact revisions and remaining release gates. Reset/isolation/failure operator scenarios are implemented and have passing checkpoint evidence. CLI, reference, measured performance and final-candidate acceptance remain open.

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

The [release fuzz inventory](docs/testing/release-fuzz.md) maps eight Core targets
and three Conformance targets to the approved test plan, including the merged
Query success-envelope validator in Conformance PR #31. The nine then-declared
targets passed [recorded ten-minute checkpoint runs](docs/testing/M1-release-fuzz-evidence-2026-10-03.md),
and the error-envelope target separately passed its
[recorded ten-minute checkpoint](docs/testing/M1-query-error-fuzz-evidence-2026-10-04.md).
Those historical records exclude the new success validator, which separately passed
its [ten-minute checkpoint](docs/testing/M1-query-success-fuzz-evidence-2026-10-04.md). The evidence
was maintainer-reviewed/merged in [Core PR #31](https://github.com/gonz0w/bsdcloud-core/pull/31);
the final eleven-target refresh remains open.

The [23-operation SDK inventory](https://github.com/gonz0w/bsdcloud-conformance/blob/493d672022bcb571cdd74bd27196ae835a2df40f/docs/testing/M1-operation-traceability.md) maps each operation to
positive/negative cases, decoded field relationships and public effects. Merged
Conformance PR #30 strengthens SDK errors and policy/key paging. Merged PR #31
adds [complete success-envelope checks and selected defaults](https://github.com/gonz0w/bsdcloud-conformance/blob/12c27720527272f83a5205c923cada967bf8ebac/docs/testing/query-success-contract.md),
preserving existing reports. Remaining input/default combinations, reference and
final candidate acceptance stay open; dedicated amd64 performance is deferred.

Proposed [Conformance PR #33](https://github.com/gonz0w/bsdcloud-conformance/pull/33) adds
[bounded multi-page ListUsers checks](https://github.com/gonz0w/bsdcloud-conformance/blob/493d672022bcb571cdd74bd27196ae835a2df40f/docs/testing/user-pagination-contract.md):
known first/next/final pages, complete fields, cursor/filter bindings, page-size
limits, empty results and public restoration. All 180 existing cases pass locally
with unchanged ordered names/schema and SDK pins. Maintainer review and final
native/reference acceptance remain open.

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
