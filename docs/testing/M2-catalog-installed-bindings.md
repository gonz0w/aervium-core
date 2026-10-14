# M2 installed catalog byte bindings and streams

One security review batch under
[Core #251](https://github.com/gonz0w/aervium-core/issues/251), parent schema #110.
Requirements M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001;
maintainer-admitted [LC01–LC12 contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md)
at canonical design `a6be3fc7f3dc3e3d08ac83e7c702502a0b90e639` (Core #250).
[Compatibility boundaries](../compatibility/M2-installed-catalog-bindings.md).
[Dated receipt](M2-catalog-installed-bindings-2026-10-14.json).

## Implemented outcome

Private `internal/catalogprocess/installed_*` components validate bundle, seed,
target, custody material, host admission and ordered root candidates together.
A fixed-index/stack preflight checks the entire canonical ASCII/no-escape grammar,
sorted unique keys and inclusive byte/depth/node/container/string caps before
the JSON decoder allocates variable strings/maps/arrays. Minimal signed-int64
tokens reject overflow, floats/exponents, leading zero and negative zero.
Nested known key sets reject missing/null/wrong-type/unknown fields.

Bundle requires a separate expected digest, exact tool paths/source-receipt
hashes/Go/target and the frozen worker size/hash. Seed binds that bundle/inventory,
exact DB/port/PGDATA/socket, four OS identities and complete effective groups;
private primary and operator/socket GIDs stay distinct. File policies reject
aliases, zero/negative/out-of-range stat fields, extra links/flags/set-ID bits,
wrong modes and byte overflow. Directory rows have no size/link/digest; pwd.db
has no digest/content branch and no component opens any source or password file.

Target matches independently supplied expected fixture, seed/bundle/profile,
server/socket lease/PID/identity/inode/mode/executable and custody values. Custody
material checks exact independently supplied records, allowed fixed paths,
sorted uniqueness and metadata-only shapes. Neither parser invents a complete
native inventory or turns detached comparison metadata into a retained resource.

Admission consumes one <=512-byte LF frame plus clean EOF. Candidate consumption
requires runtime then migrator, two <=2048-byte frames/<=4096 lifetime, no partial,
extra/trailing/error frame and independently reencoded inner <=1005-byte,
depth-4/103-node/11-entry/28-byte-string role slice with the exact semantic golden.
Every failure returns zero results, including a valid first candidate followed
by a second failure. The outer wrapper never enlarges inner limits.

Consumers are synchronous with fixed scratch/frame storage; no retry, goroutine,
early timeout return, forced reader close or invented EOF/join. They retain the
original context and compute only earlier local/serialized comparison deadlines.
A blocked Read remains inside the call until it actually returns; cancel/expired
time followed by a late EOF never revives a result. **They do not configure native
I/O deadlines or own a reader/transport/process.** The concrete launcher must
retain those resources, enforce actual timers before acquisition and provide
independent cleanup/source/kernel/Wait/VM joins. Even two valid byte candidates
remain provisional and grant no native receipt or final acceptance.

## Verification and retained boundaries

Tests use all 26 independently authored historical proposal vectors unchanged,
the independently recorded role-slice golden/digest, standard-library test
serialization, nested key/type/identity/source mutations, independent expected
process/socket values, cross-format substitutions, fragmented/error/extra streams,
blocked-read cancellation and serialized deadline expiry. AllocsPerRun probes
observe zero variable allocations for oversized strings rejected in preflight.
Exact/one-over grammar and stream arithmetic probes use explicitly synthetic
generic objects/visitors, not accepted native semantic/profile budgets.
Detached results, redacted formatting and concurrent independent parsing have
focused/race coverage. The dated receipt binds exact sources and check logs.

The frozen worker/query/module graphs, native packet and observer library,
standalone preparation and historical evidence remain unchanged. No installed
controller/Owner/observer executable, native constructor/guard, target file seal,
source/kernel/credential/FD transfer, live server, SSH key/VM or database is added
or executed. Privileged installed source/sealing/process composition is the
separate security-risk boundary; this batch groups all untrusted formats and
stream integration instead of one PR per parser.

The original design-vector expectation failure remains in its historical receipt.
The initial static advisory check was blocked by sandbox DNS; the rerun uses
network access and preserves the failed log. Its first completed scan flagged
the guarded previous-group array index (G602). Use a retained previous scalar
instead, preserving strict sorting without suppressing the check; retain that
original scan and rerun the changed component and required static checks.
Subscription-dependent dependency
review remains a CI skip, never a passed admission lane. New native execution
still requires exact signed source/build/binary/profile/measurement review;
complete LC/FC/PO/BK/RS/C/M/resource/two-install/durable-runtime/startup/operator/
public/browser/performance/release gates stay open. AWS and dedicated AMD64
performance remain deferred. No workflow, runtime dependency, service or paid
tracking automation changes; manual GitHub status/Project synchronization applies.
