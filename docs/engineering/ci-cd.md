# CI/CD Plan

For the combined repository, use the current [local verification guide](local-ci.md)
and [verification policy](../policy/verification.md). Root `make monorepo-source`
covers all three source gates and admitted full work uses `make monorepo-full`.
The old focused/profile and standalone-repository descriptions below are retained
reference, not permission to narrow current combined acceptance. Native workflows
and old bootstrap receipts grant no new execution or publication authority.

## Philosophy

CI should provide fast feedback first, then progressively more expensive confidence. Release automation must be reproducible and minimally privileged.

## Pull request pipeline

The [local verification policy](local-ci.md) defines the active M1 profiles.
Required foundation checks run on every PR; eligible changes use focused Go
regressions, while shared/uncertain changes use full quality. Build-matrix,
native and complete integration gates below are deliberate milestone/release
checkpoints unless the specific change requires them earlier. Avoid repeating
a full local run when the same commit will receive full CI validation.

### Gate A — Repository hygiene

- `git diff --check`;
- required files/docs present;
- PR title/metadata convention;
- generated files unchanged unless regeneration is expected;
- docs/config syntax checks.

### Gate B — Go quality (once code exists)

- `gofmt` check;
- `go vet`;
- unit/component tests;
- staticcheck;
- govulncheck;
- security scanner selected by M0/M1.

### Gate C — Build matrix

At minimum:

- FreeBSD amd64 build;
- FreeBSD arm64 build when supported by component;
- OpenBSD amd64 build for edge components;
- Linux build only for developer/conformance tooling that intentionally supports it.

### Gate D — Native BSD runtime smoke

Run selected tests inside real FreeBSD/OpenBSD VMs using a pinned QEMU VM GitHub Action initially. These tests prove behavior that cross-compilation cannot.

FreeBSD guests require a ZFS root. The hosted amd64 workflow selects
`15.1-zfs` with vmactions/freebsd-vm v1.6.0. The local QEMU baseline uses
the pinned builder 2.2.8 ZFS image. Before hosted boot, the job verifies the
compressed release asset, verifies its decompressed qcow2 and places that disk
in a fresh anyvm data directory for snapshot-mode use. The evidence collector
rechecks the baseline digest before guest contact and checks the mounted root
before source transfer and after the patched reboot.

The same staging step checks the exact amd64 launch profile and publishes it
beside the disk in one directory rename. AnyVM reads that local profile for
the guest hardware and SSH transport. The collector checks its digest before
guest contact. The 529-byte profile is retained verbatim from FreeBSD builder
2.2.9. [Upstream profile](https://api.github.com/repos/anyvm-org/freebsd-builder/releases/assets/726932684)

The hosted FreeBSD job checks out the upstream action by commit into a private
directory and applies the [helper verification patch](../../tools/hosted-freebsd/verify-anyvm.patch).
It checks the downloaded helper before host package setup. Each action invocation
of that helper hashes and executes the same bytes through the
[Python launcher](../../tools/hosted-freebsd/aervium-verified-helper.py).
After the helper digest matches, the launcher appends the host Python
implementation, version and executable SHA-256 to the Actions step summary.
Download verification and each launch have separate entries so a change during
package setup is visible. On the Ubuntu runner the launcher hashes
`/proc/self/exe` to identify its own executable. Shared libraries, the Python
standard library and the guest interpreter need separate evidence.
When updating the upstream action, review its download and launch sites again
and compare the helper digest with the release artifact. Host interpreter,
guest image and delegated program qualification are tracked in
[issue #76](https://github.com/gonz0w/aervium-core/issues/76).
The [local Python inventory](../testing/freebsd-zfs-python-inventory-2026-12-01.json)
records the launcher, collector and guest bootstrap source hashes, along with
the macOS interpreter, library digests and imports observed in offline fixtures.
The [Ubuntu package-hook trace](../testing/freebsd-zfs-delegated-python-2026-12-01.md)
identifies the separate system-Python paths APT can select during host setup.

### Gate E — Integration/conformance

Enabled as services mature:

- ephemeral control dependencies;
- black-box API tests;
- Terraform apply/destroy scenarios;
- lab gate for bhyve/network/storage/failover.

## GitHub Actions security

- Default workflow permissions are read-only.
- Elevate permissions at the job level only when required.
- Third-party actions are pinned to immutable commit SHAs; Dependabot proposes updates.
- Do not execute untrusted fork code in privileged `pull_request_target`-style contexts.
- Secrets are not exposed to fork PRs.
- Release jobs use protected environments/approval if credentials are required.

## Native BSD CI reality

GitHub's official runner application supports Linux, Windows, and macOS—not BSD. Initial BSD VM jobs can use `vmactions/freebsd-vm` / `vmactions/openbsd-vm` pinned to reviewed commits. Critical hypervisor/storage/physical-network testing belongs in the project lab, not nested CI.

## Release pipeline

Release candidate pipeline eventually produces:

- FreeBSD/OpenBSD binaries/packages as applicable;
- checksums;
- SBOM;
- provenance/artifact attestation;
- signed tag/release notes;
- compatibility matrix snapshot;
- upgrade/rollback notes.

GitHub artifact attestations can provide cryptographically signed build provenance and can associate an SBOM with built artifacts. Evaluate and enable this during the first binary release milestone.

## Continuous security

- Dependabot/security updates.
- dependency review on PRs.
- secret scanning/push protection when available.
- scheduled OpenSSF Scorecard for public repos.
- scheduled vulnerability checks.

## M0 implementation notes

`repo-hygiene` runs full-tree checks, strict YAML/JSON/TOML parsing, action pin
validation, ShellCheck, actionlint, foundation regression tests, and Gitleaks.
`pr-title` and `dco` run on pull requests. Tool binaries and Python dependencies
are version- and checksum-pinned; installation stays inside ignored `.tools/`.

The private repository's dependency-review API returned HTTP 403 during bootstrap.
`DEPENDENCY_REVIEW_ENABLED=false` prevents treating an unavailable feature as a
passing security gate. Do not require `dependency-review` until capability is
confirmed and the variable is enabled. Dependabot alerts and security updates
are enabled. Until dependency review is available, reviewers inspect every
dependency change and its license/vulnerability evidence manually.

`BSD foundation smoke` is manually dispatched and validates native shell/hook
behavior only. See [lab gate](../testing/lab-gate.md) for stronger evidence.
