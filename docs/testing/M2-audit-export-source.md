# Audit exporter source validation

The [connected fixed exporter](../milestones/M2-bootstrap-control-plane/audit-export-source-v1.md)
uses the actual original service owner, fourth worker connection, fixed SQL and
retained native file source. Native activation remains false before effects.

Selected pure tests are `TestExportPure` in `internal/statecontrol` and
`internal/databaseworker`, and `TestDurableExportPure` in `internal/keycustody`.
They use literal public metadata/canonical audit rows and private fake SQL, file
and owner operations. No file, OS randomness, kernel credential, key, credential,
private cryptography, helper, database, worker child or listener runs.

The fixed SQL tests inspect actual compiled statements, exact argument counts,
binary context/eight-byte unsigned bindings, typed rows and tags. They cover
capture's exact COMMIT/idle before file work, private copy isolation, concurrent
appended suffix preservation, changed checkpoint/bytes/gap/counter refusal, exact
UPDATE count, unknown COMMIT, positive COMMIT followed by expiry, uncertain rollback
and terminal no-replay. Batch tests preserve a successful mutation pair at the
64-record boundary and exercise the full unsigned sequence range. Codec tests
round-trip fixed requests/results and canonical bounded batches, reject extra or
duplicate JSON and oversized lengths before allocation, and bound base64 expansion
plus all fixed row metadata within the compiled payload envelope.

The parent/file pure tests verify the actual shared fixed order: exclusive
ownership/ACL before bytes, one complete write, file fsync, parent fsync, positive
original file close, then checkpoint. Every failed phase, short write, cancelled
sync, uncertain cleanup, empty batch and repeated attempt withholds the old
checkpoint path. Fixed filenames contain only original unsigned sequence bounds
and a nonzero independent suffix. Fake phase success is not native flush or server
COMMIT evidence. The source-only command gate refuses before acquisition.
The actual original-parent guard is exercised with a private retained-file fake:
changing its completed-copy check prevents checkpoint eligibility and successful
final release. Native read-only descriptor/hash validation remains unexecuted.

Run `sh tools/go.sh test -count=1 ./internal/auditcopy` from the repository root
for detached copy inspection. The tests read the checked-in [synthetic v1
vectors](../milestones/M2-bootstrap-control-plane/audit-record-vectors-v1.json)
and exercise exact and overlapping retries, request ID reuse, conflicting IDs
or bytes, malformed names and bodies, incomplete pairs, context and timestamp
mismatches, and the 64-row limit through the maximum unsigned sequence.
The parent fixture exercises the same preparation call as the FreeBSD writer.
These tests use no export directory or database.

Host/FreeBSD vet, static analysis and unexecuted cross-builds supplement these
inspected selections. They do not satisfy planned native/public A09–A16, actual
file/database crash cuts, complete driver/child cleanup, resource measurements or
genuine backlog/capacity recovery. No aggregate or publication hold is waived.
