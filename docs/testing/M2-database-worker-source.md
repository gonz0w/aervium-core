# M2 fixed database-worker source integration

The [approved source architecture](../milestones/M2-bootstrap-control-plane/database-worker-contract-v1.md)
connects the finite writer config/identity/target/file-lock prefix to a fixed
same-identity database child. Its engine binds the configured Unix socket,
preprotocol peer UID, fixed SQL role/peer/database/flush observations and one
original advisory-lock session. Parent and child independently bound private IPC;
normal shutdown confirms same-session unlock, local cleanup, original child Wait,
EOF, stderr/hook and original pipe closes before outer custody release.

The [root native collector/composition source](M2-installer-native-composition.md)
now connects the fixed root/postgres route to retained source checks. It remains
unqualified for actual original-entry/socket/process/cluster/auth behavior. It adds no
provision/start/status command, DDL/DML, secret/key access, listener or durable
identity storage. Complete catalog baseline, PGDATA/WAL/tablespace provenance,
key/state/clock admission, provisioning and service restart remain open.

## Non-operational validation

Only selected pure tests are executed. Protocol tests use memory readers/writers
and fake database counters; parent tests use the existing actual shared identity
lifetime with opaque resource seams. They exercise canonical/hostile request and
response bytes, both fixed metadata routes, kernel mismatch before engine creation,
Ready/check/close causality, Busy/cleanup precedence, one original cleanup,
64-check bounds, stale copies, lock-last release and uncertainty retention. The
FreeBSD (-1,EAGAIN) result is a literal unit vector, not a native syscall result.

Backend tests use literal bounded PostgreSQL frames and fake transport counters.
The isolated parser-only test binary is run with the exact private environment;
it never invokes ConnectConfig, engine open, a socket or a worker child. Driver
parser/route caches/password/fallback/hook refusal, session timeout SQL and the
fixed derived byte budget have pure coverage. No synthetic test result supplies
native or durable acceptance.

Commands are run from the repository root through the authenticated isolated
Go1.27.3 runtime. Selected source/unit checks:

- `sh tools/go.sh test -race ./internal/databaseworker -run '^Test(DatabaseProtocol|Backend)' -count=1`
- `sh tools/go.sh test -race ./internal/keycustody -run '^TestDatabase(Owner|Metadata|Pipe)' -count=1`
- parser-only compiled test with `-test.run=^TestBackendDriverConfigOnly$`, exact four-key private environment
- `sh tools/go-checks.sh` (source build/vet/staticcheck/vulnerability/gosec, including native package selection)
- `PYTHONDONTWRITEBYTECODE=1 make check lint secrets`
- BSD builds and FreeBSD test cross-compilation without executing their outputs

The [current protocol2 source build binding](M2-installer-native-worker-source-build-2026-10-22.json) records
the exact cross-built worker pin and production source hashes; its binary is never
installed or executed. The source checks' actual outcomes and exact signed candidate
are retained in the local delivery record. Iteration failures
are preserved; required final checks are distinct from selected results.

## Held and unrun gates

The shared-host preflight reports four prior Aervium Conformance fixture groups
with unverified retirement and no retained original identities. That hold prevents
new aggregate fixture checks and publication which would automatically launch
aggregate CI. `make test`, full `tools/go-quality.sh`, required exact-head PR CI
and publication are held, not waived. No reboot or historical evidence reset is
permitted. No new aggregate lane was started for this source candidate.

No product worker, database or native fixture is executed. FreeBSD source checks
and cross-compilation do not qualify pipe polling/deadlines, FD inheritance,
installed image substitution, same-identity exec, peer/socket/FS/ACL ABI, contention,
server-side unlock/connection loss, forced shutdown, original Wait/pipe/hook joins,
root provenance or native resource containment. These remain NOT_RUN. Complete
catalog baseline remains a refusal, and the consumed C0 demonstration is not rerun.
