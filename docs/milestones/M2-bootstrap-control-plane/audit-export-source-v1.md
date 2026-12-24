# Connected audit exporter source

This implements the already adopted [audit/export copy protocol](audit-export-schema-v1.md#bounded-file-copy-before-checkpoint)
from signed source checkpoint `be0693b24f1d8e021468182d5d6b0056d5711828`.
It supplies no new native acceptance, retention policy or execution authority.
The compiled native catalog and activation gates still refuse before acquisition.

## One original bounded service operation

The fixed private service exporter serializes with the original service owner.
An owner already handling another operation returns the private busy result before
export admission; the ordinary next scheduler tick may try admission again. A
failed admitted operation is never automatically replayed. The same original
five-second service epoch and 64-check budget cover capture, file work, checkpoint
and cleanup. There is no replacement context, extra deadline or new supervisor.
Export needs no signing material, Seal reservation, time advancement, public
request or recursive audit event, so it can drain a full pending backlog.

For a detached projection, [plan a backlog drain](../../testing/M2-audit-export-source.md#check-an-audit-interval)
with `audit-check --plan-drain`. The planner shares the exporter's prefix
selection and the admission capacity calculation. It cannot observe a live
checkpoint, publish files or release capacity. Only the original transaction
can establish the current counters after a batch completes.

The fourth original runtime connection is retained before its first dial during
service startup, alongside the original guard, outer and sequential bookkeeping
connections. It participates in all service idle/epoch/shutdown checks and closes
before those original connections and the ownership guard. It cannot be opened
after promotion, borrowed from the guard, or supplemented by a fifth connection.

Capture is a fixed transaction: verify the runtime session, lock the original
account anchor, check the exact manifest/export-state singleton, and compare
pending counts/bytes and indexed unsigned sequence extrema to committed events.
Read a contiguous prefix of at most64 records and131,072 canonical bytes including
LFs. Validate exact typed field profiles, canonical records and indexed context,
sequence/event ID/contract/size. A prefix ending with a mutation attempt is shortened
to leave its adjacent successful result for the next complete pair. Existing
checkpoint boundaries are preserved; no rewind or repair occurs. Exact positive
COMMIT/idle and source checks finish the read transaction before any file work.
An empty prefix creates no file, consumes no random suffix and needs no checkpoint.

The parent and child retain independent copies of the original selected bytes.
The original parent uses only its admitted held export anchor, never a caller
destination or a fresh string path. It opens a readable alias of that same held
directory, checks writer ownership0700, metadata, filesystem, ACLs and every original
edge, then creates one new exclusive no-follow0600 regular file named
`audit-v1-<first20decimal>-<last20decimal>-<random32hex>.jsonl`. The suffix comes
from independent fixed OS randomness with no override or retry. Original writer
UID/private GID, mode, single link, file identity, filesystem and ACLs are verified
before bytes. One complete write must report the exact byte count; short writes
refuse without append repair. File fsync, held-parent fsync and original file close
must all return positively before checkpoint entry. Partial/new files remain
private for explicit inspection; no unlink, truncate, rename, overwrite or deletion
path exists. Metadata is allowed to change only through the original write; later
file guards compare its captured complete metadata and original named edge.
After the writer closes, a retained read-only alias must match that same inode,
metadata, filesystem, ACL, named edge and full expected byte hash. The original
parent guard rechecks the whole completed copy through checkpoint and final
reader/parent close, under the same original five-second epoch.

Checkpoint accepts no caller batch, counter or file-success flag. On the same
original fourth connection and captured epoch, reacquire the account anchor and
require the old checkpoint unchanged. Re-read the original prefix and require
identical canonical bytes, IDs, counts and sizes. Subtract those exact counts/bytes
from current pending counters, preserve the current last sequence and any appended
suffix, and require exactly one UPDATE plus exact positive COMMIT/idle. A mismatch,
underflow, late result or unknown COMMIT is terminal. No account lock or unfinished
file operation spans the two transactions. The retained child batch is metadata,
not proof that the parent synchronized a file.

## Checking a complete copy

Before exclusive creation, the parent prepares a detached image and checks
its actual name and bytes with [the v1 reader](../../../internal/auditcopy/copy.go).
The filename ends at the last selected row even when more events were captured.
A file ending on a valid line still fails if that row falls short of the named
range. Each copy must contain the full contiguous range in the expected
environment and account, with canonical LF-terminated records, nondecreasing
event times and the same mutation pair rules as the exporter.

The reader accepts one image or compares two images in memory. For example,
copies covering 1–3 and 2–4 give four unique events and two duplicates if the
overlap matches byte for byte. A changed record for an existing event ID or a
different ID at the same sequence invalidates the whole comparison. The reader
returns only counts on success. Request IDs may span distinct events.

Pair inspection opens no path and leaves gaps between files unchecked.
For a known inclusive interval, the [offline developer tool](../../testing/M2-audit-export-source.md#check-an-audit-interval)
reads detached files and checks coverage across retries. It can also compare
two complete sets after a restore or upgrade. A match establishes equal bytes
inside the interval only. Origin, synchronization, checkpoint status and records
outside the interval require separate evidence. The original retained descriptor
and checkpoint checks still apply.

## Cleanup, duplicates and acceptance

A deadline revokes authority to checkpoint; it does not prove a blocking Write,
Sync or Close returned. Original operations and handles remain rooted until their
actual completion. Unconfirmed close, parser/IPC/SQL completion, cancellation or
panic retains sticky shutdown ownership, including the original environment lock;
no late result can revive the old operation. Retained resource release never retries
an original uncertain close. A later fresh full admission observes actual persisted
state, not an inferred rollback or a replayed checkpoint.

A crash after confirmed file/parent fsync and before known checkpoint can leave
an additional complete copy. Stable environment/account/event IDs and identical
canonical bytes identify duplicates. Each fresh operation creates a new exclusive
file; it never silently edits or removes an earlier partial or complete copy.
Database events are never deleted. No checkpoint resets sequence, history or the
pending ledger, and restore does not automatically manufacture destination-copy
provenance. Lifetime disk history remains subject to the existing operator and
resource acceptance gates, not a new source quota.

The [pure validation scope](../../testing/M2-audit-export-source.md) covers only
source ordering, typed metadata, counter arithmetic, canonical byte framing and
fault refusals. Actual filesystem flush/custody, database/native/driver/child joins,
power-loss durability, resource use and end-to-end capacity recovery remain unrun.
All existing operational, aggregate, CI and publication holds remain unchanged.
