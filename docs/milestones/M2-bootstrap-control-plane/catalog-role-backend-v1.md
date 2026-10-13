# M2 disposable protected-role backend — v1

Status: Admitted through [Core PR #226](https://github.com/gonz0w/aervium-core/pull/226),
merge `7f816e637489f31df9431302937231417c3bdc8c`, 2026-10-12.
Review: [Core #225](https://github.com/gonz0w/aervium-core/issues/225), under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
Authority: approved [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md),
[transaction ADR](../../adr/0003-m2-durable-identity-transactions.md),
[dependency admission](dependency-native-admission-2026-10-10.md),
[configuration contract](config-target-contract-v1.md),
[role slice](catalog-role-slice-v1.md) and [backend Test Design](catalog-role-backend-test-design-v1.md).

## Outcome and admission boundary

Define the missing native session/transport/cleanup boundary for the isolated
`internal/catalogroles` component merged in [Core PR #224](https://github.com/gonz0w/aervium-core/pull/224),
merge `781de842c03ff23453c5671c7ddf9e56a9463389`. Its synthetic Sessions do not
execute SQL or prove native ownership. After review, implement this **disposable
fixture backend**, with synthetic protocol/process faults before native execution.
This document supplies no product driver, startup authority, durable write or
passing native result. The full ten-family descriptor and source inventory's
null native baseline remain unchanged.

Use direct pgx v5.11.0 at source tag `5e583fa7aabfa88b796292f849fc9d7d75ac159d`,
with the corrected graph in the [source receipt](dependency-source-receipt-2026-10-10.json),
including x/text v0.41.0. Use an isolated qualification module and CGO-disabled
worker binary, not the product go.mod or a new source replacement/fork. Do not
add pgxpool, an ORM, database/sql, extensions or another database. Reconcile and
re-scan the actual worker's effective import/module graph before native admission;
the earlier import/pool probe's six runtime modules and dated clean scans are not
claims about the new worker. Preserve dependency licenses/notices.

## Source review and the process boundary

The admitted pgx ZIP SHA-256 is
`ada62e95244336484f86c274e04a6845f0c494c93b69d24f2ac4181b7c58b11d`.
This review rechecks that archive against the existing receipt. Relevant primary
sources at that tag are
[configuration](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/pgconn/config.go),
[defaults](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/pgconn/defaults.go),
[connection cleanup](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/pgconn/pgconn.go),
[background reader](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/pgconn/internal/bgreader/bgreader.go),
[frontend](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/pgproto3/frontend.go),
[DataRow](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/pgproto3/data_row.go)
and [Rows](https://github.com/jackc/pgx/blob/5e583fa7aabfa88b796292f849fc9d7d75ac159d/rows.go).

Configuration parsing builds defaults before explicit overrides; defaults stat
common socket directories and home TLS paths. Row Close drains results, with
errors available afterward. Query failures can trigger asynchronous cleanup,
including a cancel dial and a separate fifteen-second drain. IsClosed alone is
not completion. Frontend body limits precede body decoding, but do not validate
declared field counts; the background reader can queue prefetched chunks.

Consequently isolate all driver state inside one private non-root subprocess per
peer. The parent owns its pipes, process handle, target custody and the Session
adapter used by `catalogroles.Collect`. A successful driver close or CleanupDone
alone cannot release the parent: confirmed process Wait and pipe-reader exit are
required. This avoids claiming an exported join for unexported driver workers.
No shell, runtime UID switch, arbitrary binary, command line DSN or callback from
untrusted input is admitted. The trusted disposable controller launches the
worker as each installed OS identity separately; held identity/target authority
must be supplied and checked, not inferred from matching row bytes.

## Explicit connection construction

Launch the worker with exactly `PATH=/usr/bin:/bin`, `LANG=C`, `LC_ALL=C`.
Reject other environment entries, including present-but-empty PG*, HOME and USER,
before parsing or dialing. Never clear/mutate the parent process environment.
The worker has fixed, source-validated fixture socket `/var/run/aervium-schema-fixture`,
port 55434, database `aervium_fixture` and one of the two exact peer roles.
Values come from the trusted fixture description; this is not an operator config
format or permission to install the synthetic configuration example.

Construct pgx configuration through its required parser using explicit socket,
port, database, user, `sslmode=disable`, `passfile=/dev/null`,
`target_session_attrs=any`, `require_auth=none`, protocol min/max `3.0`,
and zero statement/description caches. No service key or password is supplied.
Explicit parser-key allowlisting is additional defense, not an environment gate.
Home absence prevents home TLS probes; the three base-directory metadata probes
in defaultHost remain an explicitly acknowledged parser behavior. None may select
a target, open a home/service/TLS file or initiate a connection. The only admitted
password-file read is the fixed base `/dev/null`, yielding no password.

After parsing verify then replace RuntimeParams with the fixed set below, clear
TLSConfig/Fallbacks, reject nonempty Password, clear user hooks/tracers/notices/
notifications/OAuth providers and disable statement/description caches. Install
a denying LookupFunc and a one-shot DialFunc accepting only `unix` and the exact
socket filename. Wrap the returned net.Conn immediately, before authentication,
with lifetime counters, absolute deadlines and tracked close results. A second
dial, including pgx's automatic cancel path, fails without opening a socket.
There is no retry/fallback/cancel connection. `require_auth=none` rejects password,
SCRAM, OAuth and other challenges; it **does not distinguish peer from trust**.
Actual peer assurance still requires separately held HBA/ident/OS fixture evidence.

## Snapshot and shared time

The parent starts one context before worker launch: deadline is the earlier of
the caller deadline and launch time plus five seconds. Startup, dial/authentication,
settings, snapshot, all four probes, rollback, process exit and cleanup confirmation
share that deadline. Passing it into Collect preserves it despite Collect's child
timeout. Never renew it for a query, row close, retry or observer.

Fixed startup RuntimeParams are client_encoding=UTF8, standard_conforming_strings=on,
search_path=pg_catalog, TimeZone=UTC, DateStyle=`ISO, YMD`,
application_name=`aervium-role-fixture-v1`, default_transaction_read_only=on,
statement_timeout=5000 and lock_timeout=5000. Set the socket absolute deadline
and context watcher to the original deadline with no delay. Immediately before
each setup/probe/rollback statement, assign both timeouts to the positive floor of remaining
milliseconds, capped at 5000; zero remaining rejects. Use reviewed fixed SQL plus
the validated decimal timeout value, never caller text. Client deadlines remain
authoritative even if a server timeout is delayed.

Begin exactly `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;`. Before R00,
the B00 template below returns nine boolean predicates, in this order: read_only,
repeatable_read, client_encoding, standard_strings, search_path, timezone,
datestyle, statement_timeout, lock_timeout. They compare the current settings
to the fixed values above; both timeout predicates require a positive value no
greater than the last assigned remaining budget. Substitute only the validated
decimal `remaining_ms` used by the preceding timeout pair (1–5000).
Require one row, nine true
booleans and transaction status T. The implementation must embed exact B00/setup
bytes and independently verify these comparisons before collecting; no optional
setting or failed/missing predicate may be accepted. The angle-bracket token is a
reviewed template slot, not executable SQL or caller-supplied text.

```sql
WITH limits AS (SELECT <remaining_ms>::pg_catalog.int4 AS ms)
SELECT
  pg_catalog.current_setting('transaction_read_only') = 'on' AS read_only,
  pg_catalog.current_setting('transaction_isolation') = 'repeatable read' AS repeatable_read,
  pg_catalog.current_setting('client_encoding') = 'UTF8' AS client_encoding,
  pg_catalog.current_setting('standard_conforming_strings') = 'on' AS standard_strings,
  pg_catalog.current_setting('search_path') = 'pg_catalog' AS search_path,
  pg_catalog.current_setting('TimeZone') = 'UTC' AS timezone,
  pg_catalog.current_setting('DateStyle') = 'ISO, YMD' AS datestyle,
  (pg_catalog.current_setting('statement_timeout')::pg_catalog.interval > interval '0 milliseconds'
   AND pg_catalog.current_setting('statement_timeout')::pg_catalog.interval <= limits.ms * interval '1 millisecond') AS statement_timeout,
  (pg_catalog.current_setting('lock_timeout')::pg_catalog.interval > interval '0 milliseconds'
   AND pg_catalog.current_setting('lock_timeout')::pg_catalog.interval <= limits.ms * interval '1 millisecond') AS lock_timeout
FROM limits;
```

The timeout pair is exactly `SET statement_timeout = '<remaining_ms>ms'; SET lock_timeout = '<remaining_ms>ms';`
outside the transaction; use `SET LOCAL` for both inside it. Calculate one value
before the pair, use it for both assignments and require both SET completions
and the expected idle/transaction status. These timeout controls do not recursively
assign timeouts before themselves. The original client deadline also bounds their
execution; their time is not subtracted by renewing the deadline. B00 uses that
pair's value. These template slots are the only variable SQL in this backend;
admitted R00–R03 bytes remain exact. Each BEGIN/ROLLBACK requires its exact
completion tag and expected transaction status.

Execute admitted R00–R03 bytes without parameters via simple protocol, once each,
on this connection/transaction in their existing order. No statement cache,
pipeline, batch, concurrent query, paging or extra SQL is admitted. Snapshot
visibility and role-DDL races require native tests; repeatable read alone does not
prove shared-role fencing, same-name continuity or later startup authority (#112).

## Limits before decoding and conversion

These are proposed inclusive hard ceilings, not measured native resource budgets.
Check additions without overflow; never truncate, silently drop, paginate or
publish partial output. Counters cover startup through terminal close and do not
reset per query. Read/write wrappers precede the background reader, so prefetched
bytes count too. Exceeding a limit closes the owned connection and fails terminally.

| Boundary | Ceiling / rule |
| --- | --- |
| Socket bytes | 65,536 received, 32,768 sent per worker lifetime; no reads/writes above remaining allowance |
| Protocol frame | 8,192 body bytes; checked signed length header >=4 before body allocation; 1,024 frames total |
| Before pgproto decode | Fixed bounded frame guard validates DataRow/RowDescription field counts, lengths, complete consumption and phase-specific shape before forwarding; also set MaxProtocolMessageBodyLen=8192 |
| Metadata | Exactly the active query's names/order; type OIDs text=25, bool=16, R00 count int8=20, R01 connection limit int4=23, and text format=0; other catalog OIDs remain private metadata |
| Scalar conversion | At most 28 text bytes; allowlisted names only, bool exactly t/f, integers exact minimal decimal accepted by the mapper; NULL stays nil |
| Semantic output | Existing artifact 1,005 bytes including LF; nodes 103, depth 4, container 11, string bytes 28 |
| Private pipe frame | Canonical ASCII JSON plus one LF, <=4,096 bytes; depth 3, nodes 64, container 11, string bytes 28; total <=16,384 stdout bytes, <=32 frames; stderr must be empty |

Use the following exact normal-query wire body limits (exclude five-byte header).
RowDescription is `2 + sum(name bytes + 1 NUL + 18 metadata bytes)`;
DataRow is `2 + 4 * columns + sum(value bytes)`. They derive from fixed query
columns and admitted values, independently calculated in the review receipt.
NULL contributes zero value bytes, not a fabricated empty string. Unexpected
record bytes/types/fields reject before string conversion. LIMIT controls row
count only; neither these bounds nor packet checks bound server scans/RSS.

| Query | Columns | RowDescription bytes | DataRow bytes | Rows inspected at most |
| --- | --- | --- | --- | --- |
| B00 | 9 | 285 | 47 | 2 |
| R00 | 5 | 152 | 42 | 2 |
| R01 | 11 | 337 | 85 | 5 |
| R02 | 1 | 41 | 7 | 1 |
| R03 | 1 | 38 | 7 | 1 |

The pre-decode guard rejects a field-count header of 65,535 even in a tiny frame;
post-Scan column checks cannot claim prevention of that driver allocation. Bound
startup/status/error/notice bodies by the general ceiling; count all frames and
bytes, discard redacted diagnostics, reject COPY/notifications/unknown messages
and unexpected phase transitions. Do not print or marshal raw protocol objects.
Measure actual client/server RSS and wall time with hostile unrelated catalogs,
large rejected config arrays and flooding. A ceiling too small for a legitimate
case is a failed qualification requiring review, not permission to raise it.

## Private worker messages and ownership

The parent sends only the fixed one-byte commands `0`, `1`, `2`, `3`, `C`.
The worker checks the sequence; commands map to embedded R00–R03 and close,
not supplied SQL. It first emits a `ready` frame with exactly `kind` and
`backend_pid` after B00. The PID is the driver's private server backend identifier,
an integer 1–2,147,483,647 used only by the trusted observer; it never enters an
artifact or public receipt. Each probe emits
one `columns` frame (`kind`, `columns` array), zero or more `row` frames (`kind`,
`cells` array), then one `{"kind":"end"}`. Values are only detached string,
bool, int64 or null under the query's exact schema. A failure emits one `error`
frame with exactly `kind` and `code`; codes are observation/query/cleanup.
Successful close emits `{"kind":"closed"}` then exits zero. All frames use
the admitted byte grammar and exact key sets; unknown/duplicate/extra/missing
fields, noncanonical bytes, unsolicited frames or trailing bytes reject.

The parent adapter exposes the existing synchronous Session/Rows interface;
Query accepts only the exact next embedded query. Rows.Close drains only the
bounded current reply to its end marker and checks Err afterward; it never
releases a live worker. On early rejection/cancellation the owner closes/kills
the private worker if draining cannot complete, then joins Wait and pipe readers.
No next probe or detached Session copy can resume a failed attempt. Query/start
failure that returns a partial process/connection still transfers cleanup
ownership to the controller. Error results always contain no artifact/digest.

## Confirmed cleanup and disposable server observation

Normal worker close rolls back, requires ROLLBACK completion and ReadyForQuery I,
then closes the driver connection and waits CleanupDone. Track every underlying
net.Conn close result, including asynchronous/duplicate calls; a later nil cannot
overwrite an earlier close error. The parent additionally requires the closed
frame, empty stderr, zero exit, complete pipe EOF and confirmed reader/Wait exit.
These conditions prove the client boundary, not PostgreSQL backend disappearance.

After each peer worker exits, the separately trusted disposable controller opens
one private administrator observer connection and checks the recorded private
backend PID is absent from this cluster's pg_stat_activity. PID reuse or any
remaining row rejects. It must also close/join the observer with confirmed cleanup
under the same deadline. The observer may only run this fixed bounded check and
its setup/rollback; no role/password/config data or repair is allowed. This is a
privileged fixture observation, never an ordinary runtime grant or product API.
Observer failures are cleanup failures. The observer's query template is exactly
`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = <backend_pid>::pg_catalog.int4) AS backend_present;`.
Only the previously validated private decimal PID may fill this slot. Require one
false boolean, not an empty/missing observation. This is the observer's sole
workload query; its own private backend PID and client/process close are recorded.
The trusted guest controller then checks that observer PID's OS process is absent
(ESRCH from a non-signalling process-existence check). Alive, reused, inaccessible
or ambiguous PID results fail; elapsed time is not evidence. This establishes
observer server exit without opening a recursive observer connection. Native
qualification must prove server/OS PID linkage in this exact fixture.

Per installed fixture: two peer connections and two subsequent observers total,
<=four successful database connections, sequential with at most one active.
Count every socket-opening attempt too; a failed attempt is terminal with no replacement.
Record denied internal cancel callbacks separately: they open no socket and do
not consume the four socket-opening slots. No observer opens before
the preceding worker has confirmed exit/close, and no next peer starts before
observer server exit is confirmed. Setup/fault injection uses a
separately inventoried trusted administrative lane outside this four-connection
collection attempt; it must stop before collection and cannot mask overlap.

Session.Close returns nil only after all these per-peer conditions, while the
original deadline is still live. Otherwise it returns cleanup failure and the
controller retains target/process/descriptor custody; uncertain cleanup is sticky.
An operator wall deadline of 30 seconds triggers kill/join and isolated guest
shutdown, not success or release on elapsed time. If shutdown/Wait/pipe/observer
cleanup remains uncertain, hold ownership and report terminal failure until
explicit confirmed teardown. Do not replay, auto-repair or normalize the failure.
This profile's asynchronous driver cleanup can outlive five seconds; no successful
artifact is allowed in that case. A native receipt is published only after both
peer attempts and complete guest/socket/key teardown are independently verified.

## Native entry and remaining gates

Before VM reuse, separately review inherited builder/dependency upkeep, retaining
Python/expat findings and [#76](https://github.com/gonz0w/aervium-core/issues/76).
This design does not resolve that gate. Later qualification needs two fresh exact
SQL installations with different observed protected-role OIDs, both real peers,
RS01–RS09/BK01–BK10 outcomes, candidate/query/worker/module/package/OS hashes,
limits/settings/connection counts, resource measurements and full teardown.
Keep failures/skips and redacted receipts; no native pass is asserted here.

Do not alter the qualified fixture, source inventory, expected role policy,
canonical artifact, existing component receipts or product runtime. Complete
catalog/password/HBA/ident custody, creator ACLs, native lifetime/races, startup,
operator/migration/restore/public/release acceptance remain open. AWS comparison
and dedicated AMD64 measured performance remain deferred. No new workflows,
paid automation, enabled services or live-system changes are admitted.

The isolated [wire/transport component](../../testing/M2-catalog-role-wire-guards.md),
tracked under [Core #227](https://github.com/gonz0w/aervium-core/issues/227), adds
synthetic pre-decode/cancellation/close subsets. R01's original SQL selects int4
`rolconnlimit` (OID 23), as specified by [pg_roles](https://www.postgresql.org/docs/18/view-pg-roles.html)
and [REL_18_6 catalog source](https://github.com/postgres/postgres/blob/REL_18_6/src/include/catalog/pg_authid.h).
The earlier int8-only metadata assumption is corrected; SQL and role semantics
remain unchanged. Strict int4 wire conversion can map to the existing semantic
int64 after range/canonical validation. Prior review receipts remain historical.
Worker/driver/parent/controller integration and all native qualification remain open.

The [isolated parent Session/Rows adapter](../../testing/M2-catalog-role-worker-adapter.md),
under [Core #229](https://github.com/gonz0w/aervium-core/issues/229), implements
bounded private frame consumption, fixed query commands and terminal copied-handle
semantics against a supplied trusted owner. That owner is not implemented; its
synthetic confirmation cannot qualify actual process/driver/server/observer
cleanup, prepared snapshot, peer/source custody or complete BK/native gates.

## Private worker implementation refinement

The [isolated pgx worker](../../testing/M2-catalog-role-pgx-worker.md), under
[Core #231](https://github.com/gonz0w/aervium-core/issues/231), composes the admitted
driver with wire guards and exact setup/B00/R00–R03 in synthetic exchanges. Its
private launch metadata is exactly the fixed peer plus minimal decimal original
absolute deadline (Unix nanoseconds); it accepts no DSN, SQL or operator options.
FIFO stdin/stdout are nonblocking and bound to that deadline before parser/dial.
The trusted parent must keep its original monotonic timer authoritative across
launch, termination and join; serialized wall time cannot replace it.

Normal Owner.Write(C) writes the single C byte and closes its command pipe. The
worker requires EOF immediately after C before rollback/close; extra command bytes
or delayed EOF fail under the same original deadline. This refines the private
owner contract without changing the Session API or permitting dynamic commands.
A worker closed marker still proves only its driver boundary. The controller,
actual Wait/pipe/stderr custody and server/observer absence are later bounded work;
full BK/native qualification and inherited builder upkeep remain open.

## Process-owner admission proposal

The [process-owner proposal](catalog-role-process-owner-v1.md) and
[planned PO01–PO12](catalog-role-process-owner-test-design-v1.md), under
[Core #233](https://github.com/gonz0w/aervium-core/issues/233), refine fixed source/
peer launch, manually owned file pipes, independent Wait/readers, command EOF and
strong held cleanup/controller custody. They are pending maintainer admission,
not an implemented Owner or native bridge/observer. Existing BK/native acceptance,
builder upkeep and the original Session interface/protocol remain authoritative.
