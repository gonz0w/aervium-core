# M2 isolated protected-role pgx worker

Scope: synthetic real-driver qualification component, 2026-10-12, under
[Core #231](https://github.com/gonz0w/aervium-core/issues/231) and schema gate #110.
Base: merged [Core PR #230](https://github.com/gonz0w/aervium-core/pull/230),
`521b8c859106deedb49eb538ec7a68c740092014`.
Authority: admitted [backend contract](../milestones/M2-bootstrap-control-plane/catalog-role-backend-v1.md),
[BK Test Design](../milestones/M2-bootstrap-control-plane/catalog-role-backend-test-design-v1.md),
approved PRD/EDD/TDD and dependency admission. Requirements: M2-STATE-002,
M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
[Source-bound receipt](M2-catalog-role-pgx-worker-2026-10-12.json).

## Result and boundary

The private worker composes admitted pgx v5.11.0 with the merged pre-decode
wire/transport guards. Before parsing or dialing it rejects root, an unknown peer,
missing/expired/over-five-second context and any environment other than exactly
PATH=/usr/bin:/bin, LANG=C, LC_ALL=C. Explicit configuration fixes the socket,
database, protocol 3.0, require_auth=none, /dev/null passfile and simple protocol;
TLS, fallbacks, statement/description caches, lookup and optional hooks are disabled.
Its one-shot factory denies every alternate/second/cancel dial before opening.
Parser base-directory probes and /dev/null access are admitted design behavior;
this turn contains no native syscall trace or HBA/ident/OS-peer proof.

Exact timeout pairs, BEGIN, the nine-boolean B00 snapshot, R00–R03 and ROLLBACK
are checked in order. Remaining milliseconds never increase; the original deadline
is never renewed. Metadata and raw text scalars are bounded before conversion,
including int4 R01 connection limits, int64 counts, t/f and detached known names.
The worker emits bounded canonical private frames, accepts only ordered 0123C
then command EOF, and requires rollback/I, CleanupDone and sticky transport close
before its closed marker. An error emits only a fixed observation/query/cleanup
code when output remains usable. No raw server diagnostic is published.

The private subprocess entry accepts only peer and the original absolute Unix
nanosecond deadline. It requires FIFO stdin/stdout, nonblocking pollable descriptors
and their original read/write deadlines before Run. A later trusted owner must
retain the original parent monotonic deadline across launch and kill/join; absolute
clock serialization cannot substitute for that authority. Writing C must close the
command pipe so EOF can reject trailing commands without deadlocking normal close.

The parent process/controller Owner and privileged absence observer are **not
implemented**. A worker marker, private backend PID, driver close or synthetic
Finish cannot prove process Wait/zero exit, empty stderr, all pipe-reader exits,
server disappearance or observer OS-process absence. Partial startup still requires
parent custody and confirmed teardown; no retry or elapsed-time release is supplied.
The normal integration test joins its test engine and synthetic server, not those
native resources. Actual unsolicited arrival/prefetch, process/signal/custody,
filesystem canaries, allocation/RSS and complete BK/RS/native acceptance remain open.

## Isolated source and dependency authority

`tools/catalog-role-worker.py` copies only eleven whitelisted Core production
files and the private template into a fresh module workspace. It retains the Core
module path to use its internal packages, with no replace directive, repository
checkout substitution or product module change. Template symlinks reject; copied
hashes and source-set completeness are checked. Go 1.27.2, readonly module locks,
CGO-disabled builds, trimpath and buildvcs=false prevent an unrelated containing
checkout from supplying automatic VCS provenance. The explicit copied-source
manifest and builder digest bind the actual candidate instead.

The effective graph has fifteen selected external modules, all reconciled against
the admitted archive hashes and license notices; four are runtime imported:
pgx, pgpassfile, pgservicefile and x/text. Upstream selected test dependencies are
not runtime imports. No pgxpool/puddle package is imported. Generated worker
artifacts include THIRD_PARTY_NOTICES.txt for those runtime modules. Keep that
notice file with private binary redistribution. Product go.mod stays standard-library
only; nested locks are solely for this disposable qualification worker.

Run from the Core root after pinned tools are bootstrapped:

```sh
.tools/venv/bin/python3 tools/catalog-role-worker.py --output /absolute/private/artifacts
```

The command performs component/race tests, vet/staticcheck/gosec, source and each
binary govulncheck, module/archive/notice verification and host/FreeBSD amd64/arm64
CGO-disabled builds. `--prepare /absolute/fresh/module` creates an inspectable
copied workspace without running a worker. Outputs are local ignored artifacts;
do not stage binaries, raw private observations or fixture credentials. Existing
`go-quality` runs this checker after the existing suite; no workflow or automation
is added. No new fuzz target changes the seventeen-Core/three-Conformance inventory.

## Observed verification

Independent standard-library PostgreSQL byte encoders exercise the real pinned
pgx driver, without the driver's encoder or production schema/wire tables. Both
peers pass normal, one-byte-fragmented and live-streamed modes; streamed mode feeds
the merged Session adapter and role collector while the engine is running. Both
preserve the 1,005-byte artifact and its admitted digest.

Seven behavioral families cover both-peer exchange, fifteen fault modes, seven
extra-environment entries/wrong peer before parser/dial, one-shot/denied dial and
lookup, detached scalars/output budgets, eight independent concurrent child workers
and eight private-entry rejection cases. Two test-helper entry functions are not
additional coverage families. Faults include authentication, notice canaries,
false B00, 65,535 declared fields, wrong int4 OID, nonminimal integer, truncation,
rollback status, deadline, underlying close error, partial dial acquisition,
wrong/trailing commands, an unread semantic denial and short output.

Component/race, vet/staticcheck/gosec, source and three binary advisory scans and
three cross-builds pass for the source-bound candidate. Initial component/race
runs passed but gosec reported G602 on a length-checked response/tag slice access;
an explicit index guard still produced that finding. Fixed command groups use a
single expected tag/count instead, eliminating cross-slice indexing without a
suppression or reduced gate. Both failed candidates/log hashes remain recorded
separately. These scans do not resolve host/guest Python/expat findings under #76.

This is selected synthetic BK01/02/03/04/05/06/07/08/10 evidence, not complete named
cases. There is no real PostgreSQL service, Unix socket, OS peer switch, live native
worker execution or successful observer in these tests. Cross-builds are not
native passes. Qualified SQL, native inventory baseline (null), mapper/wire/adapter
production sources and historical receipts remain unchanged.

Next: trusted subprocess/controller Owner, deadline/pipe/Wait/stderr/uncertain
custody fault integration, fixed administrator absence observer and separately
reviewed inherited builder upkeep before native fixture entry. Two fresh native
installs with different actual role OIDs and full BK/RS/C/M/catalog/startup/release
gates remain open. AWS comparison and dedicated native AMD64 measured performance
stay deferred. No new paid automation, product dependency, service or live-system change.
