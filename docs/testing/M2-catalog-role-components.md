# M2 protected-role query components

The isolated `internal/catalogroles` component implements fixed R00–R03 query
ordering and strict role-slice mapping under the [admitted collection design](../milestones/M2-bootstrap-control-plane/catalog-role-slice-v1.md).
Tracked by [Core #223](https://github.com/gonz0w/aervium-core/issues/223) under #110.
The design was admitted by Core PR #222, merge
`8b15524896e6da549574e1128ec42554dcc17bcf`.

## Component boundary and guarantees

A trusted caller supplies one exclusively held, already prepared read-only
repeatable-read session. The component provides no PostgreSQL/SSH/driver adapter,
transaction opener, session-setting installer or product integration. Its
synchronous `Session`/`Rows` seams require the backend to honor the shared attempt
context and confirm owned worker/transaction/connection cleanup. They are testable
component preconditions, not a proof that a native backend satisfies them.

`Collect` consumes the supplied session, validates the chosen runtime/migrator
peer, and passes one context with a five-second deadline (or the caller's earlier
deadline) to all four fixed queries. Preparation time remains the caller's
responsibility: a native backend must pass the original overall attempt deadline
when preparation has already consumed time, rather than restart it with Background. Every returned result is closed before the
next query, including rows returned alongside a query error. Session cleanup
runs once on all paths, including invalid peer/context. A cancellation does not
release ownership: cleanup is synchronous and may extend the call beyond the
attempt deadline while waiting for confirmation. No artifact escapes when exit
is late, failed or uncertain. Cleanup failure overrides an ordinary rejection;
the caller must retain native custody and terminally fail the backend, without
repair/replay. There is no product sticky-owner implementation in this package.

The compiled queries exactly match the admitted Markdown SQL. No caller SQL,
role/database override or mutable expected profile is accepted. Query metadata
must have the exact ordered columns; wire cells use explicit string/bool/int64/
NULL types without coercion. Context/target/version, four distinct exact names,
every role flag, connection limit and true expiry/configuration absence predicates
are checked. Missing, duplicate, substituted and fifth roles reject; the fifth
row is not scanned. Any membership/setting row rejects before scanning its
values, including false/NULL results. Unknown metadata, query/scan/iteration/
cancellation errors and failed row/session cleanup produce fixed redacted errors,
nil bytes and a zero digest; no raw error/name/config/password value is emitted.

Only all-successful probes plus confirmed cleanup within the still-live attempt
allow the partial artifact. Roles sort by symbolic key; ordered data is not
normalized. Independently checked null predicates permit semantic null values.
The detached artifact is canonical ASCII JSON with one LF and SHA-256, using the
admitted byte codec. No source/profile authority or complete catalog admission
follows from those bytes.

## Source-derived semantic encoding profile

| Bound | Exact accepted artifact limit |
| --- | --- |
| Artifact bytes, including LF | 1005 |
| Nodes, including object keys | 103 |
| Maximum depth | 4 |
| Maximum container | 11 |
| Maximum string bytes | 28 |

The accepted roles/fields/values are fixed by the initial source policy. An
independent Python encoder and SHA-256 produced the checked synthetic golden;
Go's separate standard JSON encoder agrees. Each encoding ceiling passes at
its exact value and rejects one under. These finite semantic-output bounds are
not packet/transport/native field-allocation budgets or measured server RSS.
The callback's result metadata/cells have already been allocated by its backend;
this package cannot bound that upstream allocation. The native adapter must
review/enforce transport/row/field caps before delivery and qualify the server's
actual scan/time/memory behavior. Existing SQL LIMITs alone do not supply it.

## Focused evidence

[The source-bound receipt](M2-catalog-role-components-2026-10-12.json) records
code/test/query/golden hashes, tools, checks, the earlier failed harness attempt
and unchanged protected sources. Eight named regression families cover:

- Independent golden/digest and both peers across all 24 role-order permutations;
  output detachment and exact query/sequential-close order.
- Every context/role field, NULL/type/flag/name/count drift, missing/duplicate/
  substituted/fifth rows and exact unknown/missing/extra/duplicate/ordered columns.
- Forbidden memberships/settings rejected without reading their values.
- Query/column/scan/iteration/after-close errors, including rows with query errors.
- Shared deadline, preserved earlier caller deadline, cancellation at each query,
  pre-canceled input and confirmed delayed row/session cleanup before return.
- Cleanup uncertainty, precedence, redaction and invalid inputs.
- Exact independent encoding ceilings and normative query-source equality.
- Thirty-two independent concurrent collectors under the race detector.

The first focused run failed `TestSharedDeadlineAndConfirmedCleanup`: its harness
compared the child's creation-time deadline with a timestamp taken before the
call, without allowing the intervening creation interval. The corrected test
bounds creation between call start/end, verifies one unchanged context for all
queries and additionally checks exact preservation of an earlier caller deadline.
This was a test expectation correction, not a waived product/native deadline
failure. Staticcheck also caught an ST1012 test-variable naming violation,
corrected without behavior changes or a waiver. A draft documentation link check
ran before its receipt existed and rejected that missing target. Those failed
attempts remain in the private recovery audit; later passing checks do not erase them.

All evidence is synthetic portable behavior. RS02/RS03/RS04/RS05/RS06/RS07/RS08/
RS09 have selected mapper/context/cleanup/source/redaction subsets only. SQL
scope/direction/setting visibility, finite/infinite expiry semantics, PostgreSQL
NULL/default behavior, actual peer authentication and real backend cleanup have
not been executed or qualified. RS01 and complete RS01–RS09/C01–C14 remain planned.
The existing byte parser already retains its fuzz lane; this typed-result seam
adds no parser, fuzz target, dependency, workflow or verification-selector change.
The existing conservative selector uses full quality for the new package.

## Remaining native and runtime acceptance

Before native collection, implement/review the disposable backend and its fixed
transaction/session setup, early transport caps and cleanup ownership. Separately
review inherited builder/dependency upkeep, retaining #76's Python/expat findings
and the prior native failed attempts. Qualify two fresh installs with different
role OIDs, both actual peers, all relevant named native faults, query/package/OS/
settings provenance, resource/bound measurements and confirmed teardown.

Qualified install SQL/controller, source inventory, earlier 172-observation
receipt, byte implementation and quality script are unchanged. The native catalog
baseline remains null. A partial role artifact never replaces the complete
ten-family projection, expected native profile, authentication/ownership/HBA/ident
proof, shared-role/DDL/pre-use fence or startup permission. #110/#105–#109/#111–#119
remain open. No database, VM, package, key, service, native or AWS operation runs
in this slice. AWS comparison and measured AMD64 performance remain deferred.

## Full catalog role checks for #110

The [full collector](../../internal/catalogscope/full.go) validates roles
separately from the standalone slice. Its [portable tests](../../internal/catalogscope/full_roles_test.go)
start at query 12 with the preceding result already closed. They use
literal column names and four out-of-order role records. The full role
query must match the standalone R01 text except for the explicit bigint
cast of the connection limit. The selected membership and setting
queries must match R02 and R03 exactly in both modes.

Run `sh tools/go.sh test -race ./internal/catalogscope -run '^TestFullPureRole' -count=1`.
The clean cases check canonical record order and all eleven values for
both query modes. For each of the 44 cells, substitute a different value
and then null in separate cases. Require rejection without a partial
result. Also remove or duplicate a role, add a fifth row, and supply a
forbidden membership or setting. The three overflow cases must refuse
before scanning the extra row. A failed result close must take precedence
over an ordinary refusal. The enclosing session remains with its caller.

This exercises the role helper with invented rows. It cannot establish
actual login visibility, changes to protected role OIDs across installations
or successful native session cleanup. No query or profile changes here.
