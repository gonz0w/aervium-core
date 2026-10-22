# M2 native installer collector and worker source integration

The [collector/composition contract](../milestones/M2-bootstrap-control-plane/installer-native-collector-v1.md)
connects the original root custody prefix to concrete retained cluster/process/auth
sources and the fixed root/postgres worker. This is source implementation only;
no native collection or product/database worker is executed.

## Non-operational checks

Only inspected pure selections are run:

- `sh tools/go.sh test -race ./internal/installerbinding -run '^TestNativeSourcesPure' -count=1`
- `sh tools/go.sh test -race ./internal/keycustody -run '^Test(Installer(Database|Storage)Pure|Database(Owner|Metadata|Pipe))' -count=1`
- `sh tools/go.sh test -race ./internal/databaseworker -run '^Test(DatabaseProtocol|Backend)' -count=1`
- `sh tools/go-checks.sh` for source-only host/FreeBSD compilation, vet, staticcheck, vulnerability and security analysis
- FreeBSD test cross-compilation for installerbinding, databaseworker and keycustody without executing outputs
- `PYTHONDONTWRITEBYTECODE=1 make check lint secrets`

Collector tests use synthetic source observations, byte readers and literal
kernel records. They exercise original identity/source/alias changes, mutable
CRC-valid control snapshots, immutable PID/auth digests, cancellation/late work,
partial acquisition, close joining and sticky uncertain cleanup. Five process
flag regressions failed before the taint/transition fix; that failed log is kept.
Per-dependency five-second budget checks retain the separate original source
lifetime and refuse expired ready results without a new read/process budget.

Composition tests use the real shared root lifetime with in-memory native/worker
holders. They cover original context/config/credential/native metadata binding,
missing or changed native sources before worker admission, Busy after joined
cleanup, post-open substitutions, DB/native/control/file-lock-last release,
uncertain worker/native cleanup, original ownership retention and successor refusal.
The child's pure preflight regression proves that a late source callback cannot
renew the attempt, including when the enclosing original action remains live.
No test performs native capture, filesystem/lock/sysctl, SQL, credential, key or
worker-child operations.

Protocol tests require the new root native binding and forbid it on writer input,
refuse legacy version1, compare literal cached listener PID/UID records and bound
the maximum fixed root SQL query within the existing envelope. The unsigned SQL
system-identifier conversion and real server statement behavior still require
native qualification; literal SQL inspection is not a database result.

The [new protocol2 source build binding](M2-installer-native-worker-source-build-2026-10-22.json)
records the never-executed worker and parent pin. A second build after updating
the parent pin must reproduce identical bytes, since the worker imports no parent
custody package. The [earlier protocol1 manifest](M2-database-worker-source-build-2026-10-22.json)
and both earlier reviewed branches remain historical and unchanged.

## Unrun product acceptance and held publication

Four earlier Conformance fixture groups have unverified retirement and no retained
original identities. No aggregate fixture, `make test`, full Go quality suite,
required CI or branch/PR publication is started. These gates are HELD, not waived.
No reboot, unknown-process cleanup or historical evidence reset is performed.

Native FD/FS/ACL/kernel/socket/process/loaded-policy/worker cleanup qualification,
installed build/backend/storage compatibility and complete catalog acceptance
remain NOT_RUN. The null catalog baseline still refuses activation. Durable state
registration/commit/restart loading, key/clock/profile and steady service/command
integration remain unimplemented. The consumed C0 demonstration is not rerun.
No credentials, live security changes, service startup or deployment follows.
