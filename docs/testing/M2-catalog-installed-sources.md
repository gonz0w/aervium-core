# M2 installed catalog source lifetime and target seal

Security batch [Core #253](https://github.com/gonz0w/aervium-core/issues/253),
parent [schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001; admitted
[LC contract](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-v1.md),
[Test Design](../milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-test-design-v1.md),
FC/PO/BK/local-identity profiles. Byte prerequisite Core #252 was merged at
`9cd1da4066a13af214740f4bf808c22110ba0108`, with required full CI PASS;
subscription-dependent dependency review was SKIPPED, not admission.
[Dated receipt](M2-catalog-installed-sources-2026-10-14.json).
[Compatibility scope](../compatibility/M2-installed-catalog-bindings.md).

## Implemented boundary

One private lifetime registers its strong root before acquisition, retains the
original <=30-second context/watch, and owns all sixteen fixed sources:
bundle/seed, five executable/launch dependencies and nine static seed sources.
Bundle/seed parse against separate expected digests. Every executable's count
and streamed digest must match the manifest, preserving the frozen worker.
Hashing uses <=65536-byte scratch, reads through cap plus one, and requires actual
count/stat size/EOF/digest agreement. Only bounded manifest/seed/public inventory
text is materialized. pwd.db and PGDATA have no read/hash branch; privileged
password databases, os/user, libc lookups and getent execution are absent.

The concrete FreeBSD/amd64 provider retains no-follow/nonblocking/CLOEXEC
descriptor walks, pre-open edges, CLOEXEC readback, actual stat/flags, local
UFS/ZFS mount policy, constrained three-entry ACLs and every walked edge.
Regular files retain size/link/time/content continuity. Directories retain
device/inode/owner/group/mode/flags/filesystem/ACL/edges while allowing legitimate
size/link/mtime/ctime changes. Private postgres PGDATA differs from safe root/GID-0
ancestors. No stat-only fast path replaces hashing. The raw syscall/ACL layout
follows the existing reviewed keycustody ABI; this new native behavior and its
ability to meet the original time budgets are **unmeasured**.

Root capture requires real/effective/saved UID/GID zero, no taint and exactly
canonical group zero. The internal metadata-only `Inventory.CatalogPlan`
compares fixed peers/root public groups through complete held public inventories,
sharing the existing selected UID/GID/alias/effective-membership algorithm.
Product `Inventory.Plan` still requires a parsed durable config. Ordinary peer
aliases/extras reject. Historical base root aliases such as toor remain inventory
and supply no controller source/parent authority. Root invokes no libc/getent;
ordinary peers still need their separate native installed observations.

## Exclusive sealing and terminal custody

Seal consumes one attempt, revalidates sources/root and checks exact target bytes
against independently supplied expected bindings. These comparisons do **not**
establish an actual server/socket/process. Native mkdirat exclusively creates
the fixed namespace, holds root ancestors and applies root/socket-GID 0550.
The no-follow/CLOEXEC/O_EXCL target writer is owned before work; explicit 0600
handles inherited umask/group rules. It fully writes, applies root/socket-GID
0440, fsyncs/inspects and records writer close once. Namespace/parent fsync,
read-only reopen and writer/reader stat/filesystem/ACL/edge/content comparison
precede readiness. Writer and read-only descriptors have separate records.

Possible/partial namespace creation and uncertain close retain sticky recovery
custody after local FD close. No unlink/repair/overwrite/retry or public recovery
dump exists. Successful source close proves neither file disappearance nor
outer server/VM teardown. Value copies share terminal state and close outcomes;
concurrent operations fail. Cancellation marks failure immediately. Close waits
for pending acquisition/read/guard/seal methods and the deadline callback, then
attempts every resource once. Uncertain obligations remain strongly rooted
through discarded wrappers/GC; restoration/late nil/copies cannot revive them.
Confirmed local resources may be released without restoring permission.

## Evidence and limits

Portable tests cover all sixteen source fault positions, complete public/root/
peer policy, bounded reads, failed/duplicate seals, returned partial ownership,
pending acquisition/read/seal callbacks, cancellation, concurrency, shared copies,
GC roots and cached close failure. Providers for sources/kernel/ACL/namespace
are explicitly synthetic. The positive source-lifetime fixture substitutes small
**typed tool metadata**; it does not pretend to construct a preimage of the
frozen worker SHA-256. The real constructor rejects unmatched synthetic installed
tools. Previous parser tests preserve the exact frozen worker declaration.

Pure FreeBSD stat/ACL/source-layout tests are cross-compiled with an unexecuted
test artifact. Host races and existing portable identity regressions cover the
shared policy refactor. Initial static findings for ID/index bounds, nil-context
test convention and the validated single-link conversion remain in audit logs;
explicit checks/known values correct them without analysis suppressions. Fixed
raw syscall pointer annotations follow the existing ABI review convention.
The receipt names exact final sources/artifacts/logs and failed-check limits.

No executable command/installed caller, server/database/FD transfer/SSH/VM run,
native syscall/resource measurement or product persistence is delivered. New
guest execution needs separate exact source/build/binary/harness/profile review.
Actual native source/ACL/edge/content/credential/write/fsync/freeze/close/recovery
faults and timing, installed entry, process/driver/parent/FD and same-VM preparation
composition remain open. Two fresh installs/different actual OIDs and full
LC/FC/PO/BK/RS/C/M/resource/schema/runtime/startup/operator/public/browser/
performance/release gates remain open. AWS and dedicated AMD64 performance stay
deferred; no dependency/workflow/service/paid tracking changes.
