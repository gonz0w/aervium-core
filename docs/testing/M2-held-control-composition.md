# M2 private held control/key composition

Core #107 source work follows the maintainer's 2026-10-21 sequencing approval:
private composition may proceed alongside #106 native qualification. #107 keeps
its native acceptance dependency on #106. No command, startup/action guard,
database connection, real wrapping-key access or native fixture run is admitted.

## Implemented source path

The fixed private writer and migrator constructors take a config pathname, not a
detached parsed config, supplied source handle or reusable validity token. They
reject unsupported kernel capture, root/taint and inconsistent UID triplets before
opening control data. A single original identity lifetime roots the concrete
control holder before acquisition, joins every operation and owns all cleanup.

The native FreeBSD 15.1/amd64 holder retains the original root/ancestor/parent/leaf
descriptors with the existing no-follow/read-only/CLOEXEC/nonblocking flags and
config/key ACL, filesystem and ownership profiles. Config must bind its exact
ControlFiles pathname and operator GID. The returned parsed config is separate
from the holder's immutable expected key path/UID snapshot. Full descriptor reads
are bounded to 16 KiB plus an EOF-check byte; every revalidation compares original
bytes by SHA-256 as well as metadata, flags, FS/ACL and no-follow edges.

Held config revalidation participates in every existing native identity guard
before/after the unchanged installed-helper sequence. Only the writer then opens
the configured key and parses its admitted ring privately; no ring accessor or
secret operation is exposed. The migrator never opens that file. A final guard
checks the held config/key and original identity before publishing the private
component. Copies share the existing lifetime; close/cancel/mismatch cannot revive
an admitted result after source restoration.

Cleanup joins the original operation/helper before closing identity sources and
then control/key sources. A failed identity release retains control custody.
Unconfirmed native close or lifetime cleanup becomes sticky process-shutdown
debt, preserving strong roots and refusing fresh construction. No retry of an
original close, timeout-as-cleanup proof or pathname fallback is added. Blocking
native reads/closes are not claimed interruptible; cancellation joins them.

## Validation boundary

Portable tests exercise invalid/unsupported admission, missing held controls,
actual shared-lifetime invalidation on a held-control failure, copy/restoration
refusal, sticky unconfirmed cleanup with retained original holder, and cancellation
while the original operation still owns custody. Their private resource seam opens
no path and supplies no native positive admission or key proof.

FreeBSD source builds/vet/static analysis and test cross-compilation exercise
source selection only. Native positive writer/migrator composition, source faults,
key custody and full descriptor/FS/ACL/substitution/cleanup qualification remain
**NOT_RUN** on this candidate. Historical standalone config/key/identity receipts
do not qualify the composition. Target/PGDATA separation, locks, database/catalog,
real durable transactions/provision/start/restart and first-slice acceptance remain
open. No runnable product entrypoint consumes these private constructors.
