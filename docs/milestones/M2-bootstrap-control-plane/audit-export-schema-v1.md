# M2 durable audit and export schema — v1 candidate

Status: Admitted through [Core PR #210](https://github.com/gonz0w/aervium-core/pull/210),
merge `5cc8dffc4c1157a04f591bda6c764b022b67dda0`, 2026-10-12. Owner @gonz0w.
Review: [Core #209](https://github.com/gonz0w/aervium-core/issues/209), bounded child of [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-AUDIT-001/002, M2-CRASH-001/002, M2-STATE-001,
M2-AUTH-001/002/003, M2-OPS-001/002, M2-UPGRADE-001/002,
M2-RESTORE-002 and M2-BUDGET-001.
Authority: approved [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md),
[transaction ADR](../../adr/0003-m2-durable-identity-transactions.md), admitted
[configuration](config-target-contract-v1.md), [bookkeeping](bookkeeping-schema-v1.md),
[identity state](identity-state-schema-v1.md) and [time](time-state-contract-v1.md).

This proposes two physical relations, a canonical redacted record and a bounded
at-least-once file-copy protocol. It is a design document, not an executable
migration, runtime codec/exporter or installed SQL. Merge admits only this
bounded contract. Complete CA/leaf/cursor schema, creator/role/version manifest,
operator/file custody and native/public/runtime acceptance remain open. Contract
v1 does not assign a database schema version. No current binary writes this format.
Historical M1 audit/file-sink/client reports keep their original schema and scope.

## Canonical record bytes

One event is one ASCII JSON object followed by exactly one LF (0x0a). Every field
below is present, in this exact order. There is no whitespace outside strings,
BOM, CR, duplicate/unknown field, trailing value, optional omission or alternate
JSON escape spelling. All permitted string characters are literal ASCII; quotes,
backslashes and control characters are absent from allowed values. The integer
`version` is the only JSON number. Other numeric metadata is quoted canonical
ASCII decimal: no sign, whitespace, leading zeroes (except value zero), exponent
or float. `time_nanoseconds` is the explicit exception: exactly nine decimal
digits, including leading zeroes. Encoding/decoding compares exact canonical
bytes; JSON semantic equivalence alone is insufficient. Maximum record size is
**2,048 bytes including LF**, not characters or database tuple size.

| Ordered field | Exact value and meaning |
| --- | --- |
| `format` | `aervium-audit` |
| `version` | JSON integer `1` |
| `environment_id` | Nonzero 16-byte held environment identity, 32 lowercase hex characters |
| `event_id` | Nonzero independent random 16-byte ID, 32 lowercase hex; fixed before outer COMMIT |
| `sequence` | Quoted decimal 1–18,446,744,073,709,551,615; account-context committed event order |
| `time_seconds` | Quoted decimal 0–253,402,300,799; admitted UTC Unix seconds |
| `time_nanoseconds` | Nine digits 000000000–999999999; same admitted decision pair |
| `request_id` | Nonzero random 16-byte server correlation ID, 32 lowercase hex; never caller input |
| `service` | `iam`, `sts` or `operator` |
| `action` | One fixed service-specific value from the table below |
| `account` | Exact twelve ASCII decimal digits from held context; leading zeroes retained |
| `principal_id` | Empty or committed immutable `AIDA[A-Z2-7]{17}` / `AROA[A-Z2-7]{17}` |
| `result` | `attempt`, `success` or `error`, constrained with phase/code below |
| `code` | Empty or one fixed error code below; no message/driver error |
| `resource_id` | Empty or committed immutable user/role ID with the same grammar as principal |
| `phase` | `attempt` or `result` |
| `latency_us` | Quoted decimal 0–9,223,372,036,854,775,807; checked monotonic elapsed microseconds at record construction |

`iam` actions are CreateUser, GetUser, ListUsers, DeleteUser, CreateAccessKey,
ListAccessKeys, UpdateAccessKey, DeleteAccessKey, PutUserPolicy, GetUserPolicy,
ListUserPolicies, DeleteUserPolicy, CreateRole, GetRole, ListRoles, DeleteRole,
UpdateAssumeRolePolicy, PutRolePolicy, GetRolePolicy, ListRolePolicies and
DeleteRolePolicy. `sts` actions are GetCallerIdentity and AssumeRole. Either public
service may use the fixed `unknown` / `unsupported` sentinel for an admitted
rejection; these never accept a raw unrecognized Action parameter. Sentinel
records require phase `result`, result `error` and code MissingAction / InvalidAction
respectively. They create no public action or pre-database audit obligation.

`operator` actions are the metadata labels Provision, Restore, RotateWrappingKey
and Migrate for the already approved offline outcomes. They are not command names
or permission to implement new CLI actions. Operator records use empty principal
and resource IDs, and the same attempt/success/error phase rules. Their exact
admission/file/key/restore transformations remain under #111/#116/#117/#118/#119.
Exporter checkpoint maintenance is not one of these identity/operator outcomes.

The fixed error-code set is AccessDenied, DeleteConflict, EntityAlreadyExists,
ExpiredTokenException, IncompleteSignature, InternalFailure, InvalidAction,
InvalidParameterValue, InvalidQueryParameter, LimitExceeded,
MalformedPolicyDocument, MissingAction, MissingAuthenticationToken,
MissingParameter, NoSuchEntity, RequestExpired, ServiceUnavailable,
SignatureDoesNotMatch, UnrecognizedClientException and ValidationError. A new
code requires reviewed format evolution; it cannot become arbitrary text. This
allowlist does not imply every ingress error enters a database transaction.

Phase `attempt` requires result `attempt` and empty code. Phase `result` requires
either result `success` with empty code or result `error` with a listed nonempty
code. Reads and rejections commit one result record. A successful mutation commits
an adjacent attempt/result pair with the same request/context/service/action and
principal, with individually unique event IDs and consecutive sequences. The
attempt is a committed description of the mutation attempt; it is not a streamed
pre-decision record. Only existing mutating actions and the admitted offline
state-changing outcomes use pairs; reads/sentinels cannot use phase `attempt`. No incomplete successful pair may commit.

Use the admitted decision UTC pair, never an implicit database/default clock.
Both records in a successful pair use that pair; monotonic latency may differ.
Latency ends at construction, excludes future COMMIT/response/export time, and
must not be retroactively rewritten. It supplies no public SLA or clock proof.
Reload principal authority at the account decision boundary. A rejection can name
a previously committed retired principal only if its binding is verified against
retained history; otherwise leave the principal empty. An abandoned private
allocation never appears as a resource/principal in committed audit. A successful
new user/role can appear because its registry and audit commit together. Key
operations may name the committed owning user; AssumeRole may name the role.
Never use credential IDs, caller session names or raw requested resources here.

No secrets, tokens, key IDs, raw signatures/headers, policy/trust text, ARNs, names,
paths, request bodies, SQL arguments, error messages or extra diagnostic payloads
belong in this record. IDs must come from verified server/state bindings, not
caller-provided strings that happen to match a regular expression. Audit metadata
is owner-only, not a public API. Random event IDs are correlation, not secret
material or authentication; uniqueness rejects a collision before confirmation.

[Six synthetic byte vectors](audit-record-vectors-v1.json) fix complete record
bytes, sizes and hashes for proposal review. The generation/verification recipe
and actual portable result scope are in the [Test Design](audit-export-schema-test-design-v1.md).
They establish no runtime codec, database transaction, native flush or file proof.

## Candidate physical relations

Use private schema `aervium_audit`, owned by the proposed non-login
`aervium_storage_owner`. All FKs are immediate NO ACTION. No application trigger,
rule, RLS, cascade, extension, implicit clock/default, generated expression or
SQL sequence is proposed. Context FKs use the admitted anchor. Sequence/checkpoint
values are exactly eight unsigned big-endian bytes; zero is the initial sentinel
only in export state. Same-width byte comparison gives unsigned order, without
signed bigint narrowing or float conversion. This order follows PostgreSQL 18
[source comparison](https://github.com/postgres/postgres/blob/REL_18_STABLE/src/backend/utils/adt/varlena.c#L3780)
using byte comparison; installed native ordering remains A04 verification. PostgreSQL documents
[binary storage](https://www.postgresql.org/docs/18/datatype-binary.html) and
[constraints](https://www.postgresql.org/docs/18/ddl-constraints.html); source
mechanisms alone do not qualify our installed catalog or driver.

```sql
CREATE TABLE aervium_audit.audit_event (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    sequence bytea NOT NULL CHECK (
        octet_length(sequence) = 8 AND sequence <> decode(repeat('00', 8), 'hex')),
    event_id bytea NOT NULL CHECK (
        octet_length(event_id) = 16 AND event_id <> decode(repeat('00', 16), 'hex')),
    record_contract smallint NOT NULL CHECK (record_contract = 1),
    canonical_record bytea NOT NULL CHECK (
        CASE WHEN octet_length(canonical_record) BETWEEN 1 AND 2048
             THEN get_byte(canonical_record, octet_length(canonical_record) - 1) = 10
             ELSE false END),
    record_bytes integer NOT NULL CHECK (
        record_bytes = octet_length(canonical_record)),
    PRIMARY KEY (environment_id, account_id, sequence),
    UNIQUE (environment_id, account_id, event_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);

CREATE TABLE aervium_audit.export_state (
    environment_id bytea NOT NULL,
    account_id bytea NOT NULL,
    record_contract smallint NOT NULL CHECK (record_contract = 1),
    last_sequence bytea NOT NULL CHECK (octet_length(last_sequence) = 8),
    exported_through bytea NOT NULL CHECK (octet_length(exported_through) = 8),
    pending_records integer NOT NULL CHECK (pending_records BETWEEN 0 AND 10000),
    pending_bytes bigint NOT NULL CHECK (pending_bytes BETWEEN 0 AND 16777216),
    CHECK (exported_through <= last_sequence),
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id, account_id)
        REFERENCES aervium_bookkeeping.account_anchor (environment_id, account_id)
        ON UPDATE NO ACTION ON DELETE NO ACTION
);
```

SQL bounds record shape/length, not its canonical grammar or provenance. Before
insert and on admission/export readback, strict parsing/re-encoding must agree
with indexed context, sequence, event ID and contract. There is exactly one state
row for the held context. Provision initializes its two sequence values and two
counters to zero only inside the reviewed initial state/audit transaction; a
provision pair advances them before that transaction commits. Missing rows,
unknown versions, extra contexts, inconsistent counters or noncanonical events
reject without automatic repair, sequence reset or checkpoint rewind.

For committed state, `pending_records` is exactly the number of events with
sequence greater than `exported_through`; `pending_bytes` is their exact sum of
`record_bytes`, including one LF per event. Pending events form the contiguous
interval (checkpoint, last_sequence]. Zero checkpoint means none copied yet;
zero last sequence means no event. Nonzero last/checkpoint must identify retained
rows. Advance checked uint64 sequences under account ownership, reject exhaustion
before decision, and never allocate via MAX+1, a SQL sequence or a separate audit
transaction. Rolled-back private proposals can leave no published sequence or
event ID; their sequence numbers may be reused. Only committed rows are exported.

Startup verifies held context, version, nonzero endpoints, pending canonical
records/IDs/order and exact counters in bounded pages, reading at most 10,001
pending rows or the byte cap plus one record before rejecting overflow. Retained
history is immutable and not loaded into an unbounded memory list. Historical
catalog/restore verification must also establish its applicable invariants within
the existing startup/operator budget; inability to finish is rejection, not an
assumption that old rows were checked. Native budget/retention proof remains open.

## Atomic admission and exact backlog accounting

All admitted reads (including GetCallerIdentity), rejections and mutations use
one process slot, then account-anchor FOR UPDATE, then Read Committed reload and
current authorization. Waiting consumes no connection. Preserve live custody,
confirmed decision time, identity/secret completeness and independent confirmed
Seal reservations. The outer connection performs identity, event inserts, sequence
advance and exact pending counter changes in **one transaction**. No audit write
uses the independent time/encryption connection. PostgreSQL documents
[row-lock admission](https://www.postgresql.org/docs/18/sql-select.html) and
[Read Committed](https://www.postgresql.org/docs/18/transaction-iso.html).

Before the API decision, conservatively reserve capacity for the complete possible
record set: two records for a mutating action, one for a read/rejection-only
action, at most 2,048 bytes each. Check current exact pending count/bytes plus
that bound against 10,000 and 16,777,216. Reservation is private outer-transaction
state, not a separately committed ledger or an unbounded queue. A mutating request
may conservatively be refused even if a later one-record rejection would have fit.
If the worst-case bound cannot fit, fail before mutation with fixed owner-only
capacity diagnostics; do not promise a database rejection record at full capacity.

Build the actual canonical records before COMMIT; validate their bindings and
pair rules, then insert them and update counters by the actual number and exact
sum of bytes. Release provisional slack before COMMIT; committed counters never
hold the maximum reservation estimate. All arithmetic is checked, including
sequence increment and counter additions/subtractions. Any encode, entropy,
constraint, write or definite rollback failure prevents success and one-time
credential delivery. Rejections contain no identity mutation or abandoned private
IDs; independent confirmed time/encryption bookkeeping remains explicitly allowed.
Only positively confirmed outer COMMIT permits success/initial plaintext delivery.
Unknown acknowledgement preserves unknown outcome, ends old operation authority,
requires confirmed cleanup/sticky shutdown as applicable, and forbids automatic
replay or later metadata read as permission to deliver the original secret.

Both approved backlog caps remain checked. The finite v1 allowlist produces
records shorter than 2,048 bytes, so its actual reachable maximum byte backlog
may be below 16 MiB before the count cap binds. Do not pad events or add payloads
to manufacture a byte-cap fixture. Arithmetic boundary checks can cover 16 MiB
without claiming a native valid-v1 history reaches it. Exact cap/resource claims
require the actual codec and fixture inventory, including conservative refusals.

## Bounded file copy before checkpoint

Use one private exporter under admitted process/configuration/target ownership.
No public file endpoint or second exporter is introduced. The four-connection
budget remains: dedicated ownership guard, outer authority transaction, shared
sequential time/encryption bookkeeping, and one export/reconciliation connection.
Do not overlap exporter/reconciliation beyond that slot, borrow the guard, or open
a fifth connection for utility work. The exporter has no private Seal permission.

1. On the fourth connection, read a committed immutable contiguous prefix after
   the current checkpoint, no later than the captured last sequence. A batch has
   **at most 64 records and 131,072 bytes including LFs**. Bind exact context and
   use indexed order/limit, validate every record and close the read transaction
   with confirmed cleanup before file I/O. Do not use SKIP LOCKED to omit events.
2. Under the separately admitted held export parent (owner-only directory 0700),
   exclusively create a new owner-only regular file 0600 named
   `audit-v1-<first20decimal>-<last20decimal>-<random32hex>.jsonl`. Sequence names
   use fixed-width twenty-digit decimal; suffix is nonzero independent randomness.
   Exact descriptor/ancestor/ACL/UID lifetime admission is still #107/#111 work.
   Never follow a substitute/symlink, open an existing file for append/truncate,
   overwrite an earlier copy or replace the held parent from a string path.
3. Write exactly the selected canonical bytes, verify complete write counts,
   positively synchronize the file, then synchronize the held parent for its new
   directory entry. Only then attempt the checkpoint. Go's
   [File.Sync](https://pkg.go.dev/os@go1.27.2#File.Sync) describes the primitive;
   native filesystem flush/order/custody proof remains required. Readback or a
   successful buffered write alone cannot grant checkpoint authority.
4. Reacquire the same process slot/account anchor on an available admitted outer
   connection, within the four-connection budget. No read transaction or file
   operation remains held. Require the old checkpoint to match the captured one;
   revalidate this contiguous batch's IDs/count/bytes against committed state.
   Advance checkpoint to the batch's last sequence, subtract its exact count and
   bytes from **current** pending counters, preserve any concurrently appended
   suffix and current last sequence, and positively confirm COMMIT. Mismatch or
   underflow rejects without repair. No account lock spans file I/O.

Apply the existing database operation/dependency budget and admitted shutdown
policy; exact exporter scheduling/cancellation remains an operator refinement.
A deadline revokes old operation authority, not proof a blocking Write/Sync has
returned. Retain held descriptors/ownership and worker resources until positive
completion/cleanup; uncertain cleanup forces sticky shutdown. A late worker
completion cannot resurrect checkpoint permission from a cancelled operation.

Checkpoint maintenance adds no new audit record: it copies committed evidence,
not an identity decision. Otherwise a full backlog could deadlock its own drain.
Export/status remain privately available at capacity; this grants no audit bypass
to public reads/mutations or offline identity-changing actions. Future status
contracts expose only admitted fixed metadata, not audit bodies.

A partial file stays private and is not a complete batch. Readers validate name
range, canonical lines, contiguous sequences, matching context and complete
first/last range including final LF before treating it as a complete copy. A
valid prefix of a longer named range is not completion. No footer, append-repair
or atomic file/database transaction is claimed. Short write, cancellation, panic,
file/parent Sync failure or ownership loss prevents checkpoint. Retain incomplete
or complete uncheckpointed copies for explicit inspection; retries create fresh
exclusive files, never silently delete/truncate/append them.

A crash after confirmed file/parent synchronization but before confirmed database
checkpoint can produce duplicates. Each duplicate has identical canonical bytes,
stable ID and sequence. Deduplicate by environment/account/event ID and reject
conflicting bytes for the same identity; do not deduplicate only by request ID
(the pair has two events). Unknown checkpoint COMMIT ends the old operation;
no automatic transaction replay or assumed capacity release. After fresh full
admission, actual persisted checkpoint/counters choose the next prefix. If the
checkpoint did not advance, a fresh file can repeat the same committed events.
This is a new operation, not rescue of old private authority. Export failures
cannot undo identity commits or erase admitted rows.

## Privileges, retention and remaining acceptance

The configuration's fixed peer-mapped login is **`aervium_runtime`**, not
`aervium_service`; `aervium_migrator` remains the distinct stopped-writer offline
login. This candidate corrects the earlier bookkeeping role spelling to that
admitted configuration; it neither creates a role nor broadens runtime authority.
After complete owner/default/PUBLIC revocation, propose USAGE on `aervium_audit`,
SELECT on both relations, INSERT only on `audit_event`, and column UPDATE only on
`export_state.(last_sequence, exported_through, pending_records, pending_bytes)`
for `aervium_runtime`. No runtime event UPDATE/DELETE/TRUNCATE, state INSERT/DELETE,
DDL, membership or SET ROLE authority. The bookkeeping executor gets no access.
Trusted offline creator/grants/peer mappings and complete catalog hashes must be
admitted in the manifest review; these subset rights are not installation SQL.
A compromised writer/DBA can falsify trusted metadata; audit is not tamper-proof
against database/host write administrators.

Copying never deletes database events. Checkpoint is not permission for retention,
pruning, sequence reuse or counter reset. Disk history and orphan/export files can
grow; the pending cap alone does not bound lifetime storage. Explicit reviewed
retention/operator policy and actual resource measurement remain required before
acceptance. Backup/restore/migration preserve authenticated audit history, IDs,
sequence and counters; authority-reset changes append their own admitted records.
A restored checkpoint does not prove copied files exist on a new destination.
Its authenticated provenance and destination availability must be reviewed under
#111/#116/#117; never rewind/reset automatically to manufacture evidence. Any
explicit historical re-export copies existing immutable events into fresh files,
without rewriting checkpoint/history, and requires its own operator procedure.

The [planned A01–A16 matrix](audit-export-schema-test-design-v1.md) covers native
catalog/driver/commit/flush/custody/redaction and independent public outcomes.
All native/public cases remain unexecuted. Historical M1/isolated byte receipts
retain their exact sources, failures, skips and limitations. #110/#112/#115/#105/
#106/#107 and full operator/resource/release acceptance stay open. AWS comparison
and measured AMD64 performance remain deferred. No module, runtime dependency,
Action, synchronization service or live-system operation is introduced.
