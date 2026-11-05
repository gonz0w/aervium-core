# M1 fail-closed startup operator acceptance

Approved scope: Core design PR #4, PRD-M1-009 / M1-RESET-001.
Tracking: [Conformance #17](https://github.com/gonz0w/aervium-conformance/issues/17).

```sh
make go-build
bin/startup-probe -server /absolute/path/to/aervium-core/bin/aervium-dev
```

Run as an unprivileged user. Root execution fails the suite rather than masking
permission faults. The operator owns a fresh 0700 temporary root, launches only
the explicitly reviewed absolute Core executable, uses real process deadlines
and imports no Core packages or private state. No AWS calls, CLI acceptance
execution, ambient credentials, proxies or new dependencies.

The 170 fixed assertions cover twelve scenarios: short/nondigit accounts,
hostname IAM/STS authorities, missing IAM port, invalid STS port, unknown flag,
positional argument, missing/non-directory temporary path, and temporary
directories lacking write or search permission. Permission cases first require
actual EACCES on directory creation under the same unprivileged UID. Inputs are
operator-owned and restored for inspection/cleanup.

Each child must start and exit normally with the documented CLI error status
within 15 seconds. Signals, timeouts and failures to execute cannot substitute
for rejection. Stdout is counted without retaining its contents, must be empty,
and is limited to 64 KiB; stderr is discarded and inherited pipe lifetimes are
bounded. Failed startup must leave no generated fixture. Both designated literal
loopback ports must refuse TCP connections with ECONNREFUSED after exit; a
timeout or network error does not satisfy the check. This includes cleanup when
IAM binding precedes invalid STS binding. These are post-exit port assertions,
not continuous observation of every transient TCP bind during initialization.

After every rejection, start valid Core on both exact ports with a writable
protected directory. Its generated fixture must pass the existing 0700/0600
ownership/schema/CA checks, and the official STS SDK must authenticate the fresh
bootstrap identity. Graceful shutdown must remove the fixture and both ports
must again refuse connections. Final operator-root cleanup precedes report
publication. Reports include only SDK versions and fixed case booleans, without
credentials, paths, endpoints, raw responses or audit data.

```sh
AERVIUM_STARTUP_SERVER=/absolute/path/to/aervium-core/bin/aervium-dev \
  sh tools/go.sh test -race ./internal/probe -run '^TestStartup' -count=1
```

Ordinary unit CI skips external-process integration without that explicit binary;
BSD cross-builds include the executable. The paired native runner builds/hashes
it and runs it separately from the 180 SDK/diagnostic, 60 reset, 181 isolation and
77 recovery cases. Root-controlled native VMs use their existing nonroot `nobody`
account with supplementary groups cleared. Verified nonsecret executable copies
are read/execute-only in a traversable staging parent; the worker directory and
all fixtures remain private. The child receives only its own TMPDIR, with no
checkout credentials, source tree, cache or private audit capture forwarded.
Staging cleanup completes before evidence is accepted. Failure to drop privileges,
a missing executable or a partial/duplicate/failed report closes the native gate.

Distinct-revision upgrade/rollback, exact final-candidate refresh, CLI review and
workflows, bounded AWS reference, release fuzz and measured performance remain
open before M1/C1/C2 acceptance. This slice covers fail-closed invalid startup;
it does not close the entire M1-RESET-001 requirement.
