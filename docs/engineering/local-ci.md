# Local verification and Actions cost control

Routine Actions jobs run on the maintainer's macOS ARM64 machine with labels
`self-hosted`, `macOS`, `ARM64`, `bsdcloud-local`. GitHub still owns the checks:
`repo-hygiene`, `dco`, `pr-title` remain required, with signed commits and
maintainer review/merge. PR jobs accept owner-authored branches in this private
repository. Bot, fork and other contributor candidates require maintainer review
and an owner-authored branch before source checkout on this account. A fixed
metadata guard fails the required jobs before checkout; it never turns an
untrusted candidate into a passing skipped status.
There is no automatic hosted fallback. An offline Mac leaves checks queued;
it does not permit merging without checks.

Every PR runs repository structure, workflow/shell lint, foundation regressions
and secret scans. Core/Conformance additionally run their complete Go quality
suite for code, module, tooling, workflow or unknown changes: vet, ordinary/race
tests, staticcheck, govulncheck, gosec, bounded fuzzing and BSD cross-builds.
Only top-level Markdown/license and Markdown/JSON under docs select foundation
checks alone. Deleted/renamed code, an empty diff or a failed comparison selects
full quality. Selection happens inside the required job, so documentation PRs
never lose their required status through workflow path filters.

Protected-main pushes repeat foundation checks; Go quality already passed on
the PR. Manual `Repository foundation` dispatch runs full quality. Console
retains foundation checks until its product milestone adds an approved test plan.
Dependency review remains conditional on the existing API capability setting;
it also uses the local runner when enabled.

## Runner operations

These are personal-account repositories, so each has a separate runner
registration. The shared management script lives in the sibling Core checkout:

```sh
cd ../bsdcloud-core
python3 tools/local-runner.py install
python3 tools/local-runner.py start
python3 tools/local-runner.py status
python3 tools/local-runner.py stop
```

Installation verifies the official macOS ARM64 runner 2.337.0 archive against
its fixed SHA-256, requires Python exactly matching `.python-version`, and uses
the existing `gh` owner login to obtain one-hour registration tokens privately.
It never prints tokens. GitHub runner automatic updates remain enabled. State,
credentials, logs and checkouts stay in ignored `.tools/local-runners/` with
owner-only setup permissions. Start uses background listeners without installing
system services or changing login items. Start again after a reboot; keep the Mac
awake and network-connected during checks. Stop after current jobs finish.
The registered runner's Settings → Actions → Runners page shows connectivity.

Only trusted private repository code should run under this maintainer account.
Runner processes do not inherit host AWS/GitHub credential environment variables
or the SSH agent socket. This is not an OS sandbox: a dedicated OS account or
machine is the later isolation option if additional contributors join.

Each checkout is cleaned normally. A `.tools` symlink attaches a repository,
OS, architecture and Python-version scoped cache under `RUNNER_TOOL_CACHE`;
checkout cleanup removes the link, preserving the external cache. Existing
bootstraps still verify tool/archive pins and module locks. No GitHub cache
storage is used. Native evidence uses separate disposable guests and verified
tracked-source archives; the local cache never becomes a product artifact.

## BSD and release checkpoints

Use Core's `tools/local-bsd.py` for deliberate local BSD checkpoints. It uses the
same reviewed FreeBSD 15.1/OpenBSD 7.9 AMD64 builder images as the earlier hosted
lane, with fixed compressed and expanded image digests. It boots QEMU snapshots,
forwards SSH only to loopback, rotates the public builder bootstrap key, and
reuses exact-source verification, native patch/reboot, package/tool hashes,
strict test/case inventories and sanitized reports. On ARM, AMD64 uses TCG
software emulation and cannot satisfy dedicated performance acceptance.

```sh
cd ../bsdcloud-core
python3 tools/local-bsd.py boot-check --os FreeBSD
python3 tools/local-bsd.py boot-check --os OpenBSD
# Clean, exact committed candidates; earlier Core is a separate clean checkout.
python3 tools/local-bsd.py run --os FreeBSD \
  --conformance ../bsdcloud-conformance --previous-core <clean-earlier-core>
python3 tools/local-bsd.py run --os OpenBSD \
  --conformance ../bsdcloud-conformance --previous-core <clean-earlier-core>
```

Run OS checkpoints sequentially and keep all candidate checkouts unchanged until
each run finishes. Prerequisites are QEMU (`qemu-system-x86_64`), zstd, OpenSSH and Python. Images
are downloaded once and checksum-verified on reuse; fresh snapshot changes are
discarded after each attempt. Review only `.tools/native-report/<os>.json`.
A boot check verifies the launcher, not product acceptance. A failing attempt
removes any old report for that OS; a new report is published only after native
checks, VM teardown and unchanged-baseline verification. Keep private logs,
keys and caches out of issues, PRs and artifacts. Run exact final candidates
before making final acceptance claims. Batch native/fuzz checkpoints at meaningful
code or release boundaries; documentation-only evidence PRs need no new VM run.
Existing local ten-minute release fuzz procedures remain unchanged.

Hosted BSD workflows remain an optional fallback with a required boolean
`allow_hosted` input defaulting to false. A dispatch without `allow_hosted=true`
skips both hosted jobs. Deliberately opting in spends GitHub Actions minutes;
no hosted run is part of ordinary PR/main verification. Hosted report retention
remains 30 days and exact-file-only. AWS reference and dedicated AMD64 performance
remain deferred; the migration does not close any product release gate.

Rollback is a reviewed workflow change restoring the hosted runner labels and
Python setup step. Existing protections remain in force; do not bypass statuses
or automatically increase the Actions budget.
