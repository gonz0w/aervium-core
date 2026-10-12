# M2 protected-role catalog collection slice — v1

Status: Admitted through [Core PR #222](https://github.com/gonz0w/aervium-core/pull/222),
merge `8b15524896e6da549574e1128ec42554dcc17bcf`, 2026-10-12.
The [isolated query component](../../testing/M2-catalog-role-components.md) supplies
synthetic mapping/cleanup subsets only; native qualification remains separate.
Review: [Core #221](https://github.com/gonz0w/aervium-core/issues/221) under
[Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [admitted projection contract](catalog-projection-contract-v1.md),
[schema manifest](schema-manifest-v1.md), [exact disposable SQL](schema-native-fixture-v1/install.psql),
[PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md) and
[focused slice Test Design](catalog-role-slice-test-design-v1.md).
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.

## Review outcome and authority

Fix the first disposable collector's role query scope, safe field mapping and
rejection rules. This is a collection slice of the roles/membership family and
setting-denial boundary, not the complete ten-family descriptor. It adds no
installer, product database driver, startup permission or runtime profile.
A later signed implementation and native qualification must establish actual
visibility, transport/byte limits, query provenance and two-install results.

The projection design was admitted by Core PR #218, merge
`58ad7ecde7982be6ddf74efcc205b8405b8b54ac`. The isolated canonical byte codec
merged in Core PR #220 at `91b6953ed33c6fa51fc16831c2ce2fc9982c39e2`.
Those portable C03/C12 subsets do not authorize a semantic role observation.
The [prior SQL/ACL receipt](schema-native-fixture-receipt-2026-10-12.json) retains
172 bounded observations and four failed expectations. It supplies neither this
collector's native results nor a complete expected catalog baseline.

The source inventory SHA-256 remains
`3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8`;
its `native_catalog_baseline` remains null. Expected role identities and flags
come from the reviewed SQL, never the observed database. A matching partial
artifact, database-supplied hash or successful earlier receipt cannot admit use.

## Exact role policy and semantic mapping

The initial SQL creates these four distinct PostgreSQL roles. IAM identities in
application tables are a separate concept and are never read by this collector.

| Exact name / symbolic key | LOGIN |
| --- | --- |
| `aervium_bookkeeping_executor` | false |
| `aervium_migrator` | true |
| `aervium_runtime` | true |
| `aervium_storage_owner` | false |

Every role requires superuser, inherit, create-role, create-database, replication
and bypass-RLS false. The fixture's omitted connection-limit/expiry/settings
options propose `connection_limit: -1`, `valid_until: null` and
`configuration: null`. The pinned [role creation source](https://raw.githubusercontent.com/postgres/postgres/REL_18_6/src/backend/commands/user.c)
supports these proposed defaults; native qualification must still confirm them
rather than treating this document as a captured result. A non-null expiry,
including either infinity, or an explicit empty configuration array rejects. No alternate value is admitted.

Each accepted role record has exactly these eleven fields:
`name`, `superuser`, `inherit`, `create_role`, `create_database`, `login`,
`replication`, `bypass_rls`, `connection_limit`, `valid_until`, `configuration`.
Names are the exact ASCII allowlist bytes, flags are booleans and the limit is a
minimal signed integer. The last two fields are null only after their SQL null
predicates are true; never manufacture null from a missing/failed observation.
Unknown/missing/duplicate keys, wrong types, duplicate/substituted names or any
unexpected attribute rejects before canonical emission. Sort accepted records
by canonical symbolic key bytes, preserving all four; query row order is irrelevant.

The [PostgreSQL role view](https://www.postgresql.org/docs/18/view-pg-roles.html)
hides passwords. The pinned
[18.6 view definition](https://raw.githubusercontent.com/postgres/postgres/REL_18_6/src/backend/catalog/system_views.sql)
derives role configuration from global per-role settings. Neither observation
proves password absence. Do not select `rolpassword`, query `pg_authid`/`pg_shadow`,
serialize password placeholders, or grant catalog access/helper authority.
Peer-only HBA/ident and source/ownership custody remain #108/#109/#111 boundaries;
missing authentication proof blocks full startup even if this slice matches.

## Fixed query proposal

The SQL below is the admitted query source. The isolated component embeds exact
query bytes and records their hashes; no native backend or installed collector
is qualified by that component.
No caller SQL, role name, database selector or search-path override is accepted.
Qualification uses the disposable `aervium_fixture` database and both real peer
logins separately: `aervium_runtime` and `aervium_migrator`. The controller knows
which peer it opened and must require that exact identity, not merely either one.
An admin connection with SET ROLE is not actual-peer visibility evidence.

Use one read-only repeatable-read transaction per peer, with fixed `pg_catalog`
search_path, UTF-8 client encoding and UTC/ISO session formatting. R00 must first
verify current_user and session_user equal the chosen peer, current_database is
the held target, and server_version_num is the pinned `180006`. The native
qualification also binds authenticated package/OS/source provenance independently
of that version string. Resolve the target database through `pg_catalog.pg_database`
with an expected-one/limit-two probe and retain its OID only inside the transaction.
Missing/extra target rows, permission/query errors or uncertain completion reject.
No target lookup failure may turn the setting probe into an empty success.

### R00 — redacted context and target resolution

```sql
SELECT
  CASE WHEN session_user IN ('aervium_runtime', 'aervium_migrator')
    THEN session_user::text ELSE NULL END AS peer,
  (current_user = session_user) AS identity_equal,
  (pg_catalog.current_database() = 'aervium_fixture') AS target_equal,
  (pg_catalog.current_setting('server_version_num') = '180006') AS version_equal,
  (SELECT pg_catalog.count(*) FROM (
    SELECT 1 FROM pg_catalog.pg_database AS d
    WHERE d.datname = pg_catalog.current_database()
    LIMIT 2
  ) AS bounded_target) AS target_count;
```

Require one result row, exact known field names/types, the controller's chosen
peer name, every boolean true and target_count exactly one. The count consumes
only the bounded target probe, not an unbounded inventory aggregate. R00 returns
no arbitrary user/database/version strings; the target OID remains query-internal.
An SQL error or missing result rejects rather than inventing these values.
The later implementation validates R01's exact result column names/types too;
its wire aliases `valid_until_absent` and `configuration_absent` must both be
true before mapping to the semantic null fields. No SQL NULL boolean is true.

### R01 — reserved role discovery and exact attributes

```sql
SELECT
  CASE WHEN r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  ) THEN r.rolname::text ELSE NULL END AS name,
  r.rolsuper AS superuser,
  r.rolinherit AS inherit,
  r.rolcreaterole AS create_role,
  r.rolcreatedb AS create_database,
  r.rolcanlogin AS login,
  r.rolreplication AS replication,
  r.rolbypassrls AS bypass_rls,
  r.rolconnlimit AS connection_limit,
  (r.rolvaliduntil IS NULL) AS valid_until_absent,
  (r.rolconfig IS NULL) AS configuration_absent
FROM pg_catalog.pg_roles AS r
WHERE pg_catalog.left(r.rolname::text, 8) = 'aervium_'
LIMIT 5;
```

Discover all roles with the reserved prefix, including unrecognized names. The
CASE masks unexpected names; a null name rejects without logging it. Expect
exactly four distinct allowlisted records, not merely four rows. The fifth row
always rejects as overflow, regardless of row order. A rename away from the prefix
still fails the exact expected-name set. A same-name replacement needs OID/custody
continuity protection in #112; a matching detached record cannot supply it.

### R02 — any membership touching a protected role

```sql
SELECT true AS forbidden_membership
FROM pg_catalog.pg_auth_members AS m
WHERE m.roleid IN (
  SELECT r.oid FROM pg_catalog.pg_roles AS r
  WHERE r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  )
) OR m.member IN (
  SELECT r.oid FROM pg_catalog.pg_roles AS r
  WHERE r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  )
)
LIMIT 1;
```

[Memberships](https://www.postgresql.org/docs/18/catalog-pg-auth-members.html)
are cluster-wide. Expected zero means the first row rejects: inbound, outbound,
self/indirect-path entry, predefined privilege or any admin/inherit/SET option.
Do not filter by option flags, login status, database or resolvable external names.
There is no endpoint/grantor inner join that could hide an unexpected edge.
R01 success is a prerequisite; a missing protected role cannot make R02's empty
result admissible. Accepted memberships are an explicit empty inventory.
This zero-membership profile does not emit or admit positive membership records;
a future nonempty profile must separately specify resolved endpoints/grantor,
all three options, keys, duplicate handling and independent native expectations.

### R03 — forbidden role/database setting rows

```sql
SELECT true AS forbidden_setting
FROM pg_catalog.pg_db_role_setting AS s
WHERE s.setrole IN (
  SELECT r.oid FROM pg_catalog.pg_roles AS r
  WHERE r.rolname::text IN (
    'aervium_bookkeeping_executor', 'aervium_migrator',
    'aervium_runtime', 'aervium_storage_owner'
  )
) OR s.setdatabase = (
  SELECT d.oid FROM pg_catalog.pg_database AS d
  WHERE d.datname = pg_catalog.current_database()
) OR (s.setrole = 0 AND s.setdatabase = 0)
LIMIT 1;
```

[Setting rows](https://www.postgresql.org/docs/18/catalog-pg-db-role-setting.html)
are also cluster-wide. This initial empty profile denies every protected role's
settings in any database, every setting row for the held target database (even
for another role), and the all-roles/all-databases zero/zero scope. Unrelated
roles' settings in other databases are outside this slice. Zero is a typed global
scope, not a missing reference to be discarded by an inner join. Any matching
row rejects, including null or empty `setconfig`; never read, unnest, hex-encode
or print its values. Accepted settings are an explicit empty inventory.
R03 does not prove effective server/session configuration, function-local settings,
HBA/ident identity, ownership, outside grants or creator default ACLs. Those
mandatory inputs retain their separate families and native/runtime boundaries.

## Partial artifact, bounds and lifetime

Use a distinctly named qualification artifact, never the complete
`projection_contract: 1` descriptor or its expected fingerprint. Proposed root
keys are exactly `role_slice_contract: 1`,
`profile: "pg18.6-initial-four-role-v1"`, `roles`, `memberships`, `settings`.
The roles array contains the four records; the last two arrays are empty only
after successful denial probes. This version/name binds this narrow format,
not package/source authority or a complete native baseline. Add source/query/
provenance bindings in a separate redacted receipt. Unknown root keys reject.
Use the admitted byte codec plus an independent encoder for exact ASCII JSON,
minimal integers, field/key ordering and one-LF SHA-256. Semantic validation must
precede digest; a generic valid JSON scalar/array is not a role-slice artifact.

| Probe | Expected rows | Maximum observed before rejection |
| --- | --- | --- |
| R00 target resolver | 1 | 2 |
| R01 reserved roles | 4 exact names | 5 |
| R02 touching memberships | 0 | 1 |
| R03 scoped setting rows | 0 | 1 |

These are source-derived expected row counts for this slice, not measured native
record/transport/complete descriptor limits. Fixed expected names and null/boolean/
integer fields permit finite semantic output; the implementation still needs
explicit reviewed SQL-result bytes, row/field, parser/node/depth/container/string,
record and artifact byte caps, with inclusive and one-over checks. Qualify/review
those caps before collecting or publishing a passing native profile. Do not reuse
the byte codec's arbitrary caller limits as measured catalog budgets.

Use bounded row delivery; no unbounded JSON/array aggregate, pagination, substring
truncation, dynamic query, data-row access or partial accepted output. These
LIMITs do not bound shared-catalog scans, view evaluation, query planning, server
RSS or deadlines. Measure those separately, including hostile unrelated catalog
size and forbidden large config arrays. Client/transport bounds cannot substitute
for server measurement; no complete native resource claim follows from this slice.

The disposable controller must fit at most four total connections and collect
peers sequentially with one connection at a time. Preserve the five-second total
dependency/transaction-attempt budget and explicit operator wall deadline; each
query/lock timeout uses remaining time, never renews it. Retain the connection,
workers and target ownership until confirmed exit/cleanup. Uncertain cleanup is
terminal sticky failure, with no success artifact, automatic repair or replay.
A read-only snapshot does not fence shared-role changes or later use. Product
DDL/shared-role races, held custody, same-name replacement and pre-use continuity
remain #112; no detached artifact authorizes decryption or listener bind.

## Implementation and native review entry

After maintainer admission, implement the bounded disposable collector and strict
semantic mapper with synthetic fault tests. Separately review inherited builder/
dependency upkeep before native fixture reuse, retaining the [existing advisory
tracker #76](https://github.com/gonz0w/aervium-core/issues/76), Python and expat
findings and the prior failed attempts. Run two freshly installed fixtures with
actual different protected-role OIDs, both peer logins, all named faults, exact
query/source/package/OS/settings/bound receipts and confirmed teardown. Preserve
any visibility or resource blocker rather than adding grants or declaring a skip
successful. No native execution or new passing C01–C14 result exists in this PR.

Only the bounded design issue can close on review/merge. Complete catalog/profile,
#110/#105–#109/#111–#119, native authentication, product integration and release
acceptance remain open. AWS comparison and measured AMD64 performance stay deferred.

The isolated component is tracked under [Core #223](https://github.com/gonz0w/aervium-core/issues/223).
Its [receipt and limitations](../../testing/M2-catalog-role-components.md) do not
qualify a native backend, transport bounds or complete role/catalog baseline.

The missing disposable session/transport boundary is proposed in the
[backend contract](catalog-role-backend-v1.md) and
[BK Test Design](catalog-role-backend-test-design-v1.md), under Core #225.
It remains review-only; native execution additionally requires builder upkeep.
