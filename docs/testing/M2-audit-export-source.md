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

## Check an audit interval

Use the [developer checker](../../tools/audit-check/main.go) to answer two
questions. Do the supplied files contain every expected sequence? If a second
set is available, did every event survive byte for byte?

Run from the repository root with [prepared tools](../engineering/development.md).
Use detached, immutable fixtures in trusted private directories. Command arguments
can appear in shell history and process listings. Keep live exports, customer
data and secrets out of this workflow.

```text
sh tools/go.sh run ./tools/audit-check [--expect-pair FILE] ENV ACCOUNT FIRST LAST FILE... [(--against|--after-restore|--after-rotation) FILE...]
sh tools/go.sh run ./tools/audit-check --plan-drain ENV ACCOUNT FIRST LAST FILE...
```

Supply the expected nonzero environment ID in 32 lowercase hex digits, the
12-digit account and positive decimal sequence bounds from an independent
source. Inferring the interval from available files could hide a missing first
or last file. Choose whole files within those inclusive bounds. Each side
accepts up to 256 regular files in any order, each with its original v1 name,
at most 64 records and at most 131,072 bytes. The checker rejects symlink
leaves, incomplete files, gaps, extra records, conflicts and backwards time.
An interval starting above one can begin with a result whose attempt predates
the interval. The checker cannot validate that earlier attempt.

Use `--plan-drain` with one set to model the full pending interval. Set FIRST
to the known checkpoint plus one and LAST to the last committed sequence.
Use synthetic copies representing those rows, since a file alone cannot
establish whether its rows are still pending. The plan counts identical retries
once, includes newlines in byte totals and keeps successful pairs together.
It rejects more than 10,000 pending records or 16,777,216 pending bytes.

`read_after` and `mutation_after` count projected batches that would need to
reach a confirmed checkpoint before one or two maximum-size records fit.
Zero means space already exists. Minus one means even a full drain cannot
recover the needed sequence numbers. Restore and rotation both need the
two-record budget. These projections assume no concurrent additions and
do not grant admission or advance the checkpoint.

For comparisons, FIRST and LAST describe the
original interval. Select LAST independently from the pre-operation record.

| Option | Required history on the right |
| --- | --- |
| `--against` | The same events through LAST |
| `--after-restore` | The same events followed by a successful Restore pair |
| `--after-rotation` | The same events followed by a successful RotateWrappingKey pair |

Recovery comparisons require the operator attempt at LAST + 1 and matching
success at LAST + 2. Supply whole copies ending there, before later activity.
The two sets can use different batch boundaries and retry counts.

To identify a particular operation, supply `--expect-pair FILE` before ENV
with either recovery mode. Save the two canonical audit lines from the
original synthetic proposal independently, including both final LFs. Supply
only those lines in a regular file in a trusted directory. Deriving them from
the observed export would make this check circular. A different request ID,
event ID, time or latency fails even when the operation type is correct.
The option is invalid for single sets and `--against`.

Try the first four synthetic vectors. The original exports overlap at sequences
2 and 3. The example also adapts the synthetic operator vector to add a
restore attempt and result.

```sh
python3 -B - <<'PY'
import json
from pathlib import Path
import subprocess
import tempfile

source = Path("docs/milestones/M2-bootstrap-control-plane/audit-record-vectors-v1.json")
vectors = json.loads(source.read_text())["vectors"]
rows = [v["record_ascii"] for v in vectors[:4]]
with tempfile.TemporaryDirectory() as directory:
    def batch(first, last):
        leaf = f"audit-v1-{first:020d}-{last:020d}-{'a' * 32}.jsonl"
        path = Path(directory) / leaf
        path.write_bytes("".join(rows[first - 1:last]).encode("ascii"))
        return path

    command = ["sh", "tools/go.sh", "run", "./tools/audit-check",
               "1" * 32, "000000000001", "1", "4"]
    before = [batch(2, 4), batch(1, 3)]
    subprocess.run([*command, *before], check=True)
    subprocess.run([*command[:-4], "--plan-drain", *command[-4:], *before], check=True)
    subprocess.run([*command, *before, "--against", batch(1, 4)], check=True)
    event = json.loads(vectors[5]["record_ascii"])
    event.update(action="Restore", phase="attempt", result="attempt")
    rows.append(json.dumps(event, separators=(",", ":")) + "\n")
    event.update(event_id="8" * 32, sequence="6", phase="result", result="success")
    rows.append(json.dumps(event, separators=(",", ":")) + "\n")
    expected = Path(directory) / "expected.jsonl"
    expected.write_bytes("".join(rows[4:]).encode("ascii"))
    subprocess.run([*command, *before, "--after-restore", batch(1, 6)], check=True)
    bound = [*command[:-4], "--expect-pair", expected, *command[-4:]]
    subprocess.run([*bound, *before, "--after-restore", batch(1, 6)], check=True)
PY
```

Expected standard output

```text
unique=4 duplicates=2
pending=4 bytes=1839 duplicates=2 batches=1 read_after=0 mutation_after=0
batch=1 first=1 last=4 bytes=1839
match unique=4 before_duplicates=2 after_duplicates=0
preserved=4 operation=Restore appended=2 before_duplicates=2 after_duplicates=0
preserved=4 operation=Restore appended=2 before_duplicates=2 after_duplicates=0 pair=matched
```

Each side must independently cover its entire interval. Retries count only
when canonical bytes match. A repeated request ID alone never merges events.
On rejection the checker exits nonzero with a fixed diagnostic and no counts.
It never repairs files, verifies provenance, moves a checkpoint or decides
whether a restored service may start.

Run `sh tools/go.sh test -count=1 ./internal/durableaudit ./internal/auditcopy ./tools/audit-check`
for the record, coverage and command tests.
