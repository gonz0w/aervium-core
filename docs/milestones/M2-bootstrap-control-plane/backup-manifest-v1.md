# M2 backup manifest and recovery decisions

This is a proposal for [#412](https://github.com/gonz0w/aervium-core/issues/412)
under [#116](https://github.com/gonz0w/aervium-core/issues/116). Reviewers can
check the example today. No product command reads or writes this format.

The [recovery design](EDD.md#backup-restore-and-key-rotation) requires a
stopped writer, an isolated restore target and fresh authority before restart.
The manifest binds one exact dump to its source and its decision time.
A valid tag alone cannot authorize a restore or prove the dump is the latest.

For detached development inputs, [compare the proposed layout with the
source](../../getting-started.md#compare-an-isolated-restore-layout) to catch
directory reuse before restore or rollback recovery. Matching account IDs and
disjoint path names cannot establish installation identity or exclude native
aliases, external WAL or tablespaces.

## Proposed v1 bytes

Use a fixed 250-byte manifest beside one dump. Offsets start at zero. Encode
unsigned integers in big-endian order. Digests and identifiers are raw bytes.
Reject truncation, trailing bytes and unknown versions. There is no padding,
filename, command, connection string or optional field.

| Offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 8 | ASCII `AERVBKP` followed by one zero byte |
| 8 | 2 | Manifest version 1 |
| 10 | 16 | Nonzero source environment ID from the account anchor |
| 26 | 12 | Account ID as ASCII digits, including leading zeros |
| 38 | 16 | Nonzero active wrapping-key ID at backup |
| 54 | 20 | Raw Git SHA-1 of the reviewed source commit |
| 74 | 28 | Fourteen installation contract versions, two bytes each |
| 102 | 32 | SHA-256 of the exact [source inventory](schema-source-inventory-v1.json) bytes |
| 134 | 32 | SHA-256 of the separately approved source build and dump-tool profile |
| 166 | 8 | [Decision watermark](time-state-contract-v1.md) in UTC Unix seconds, 0 through 253402300799 |
| 174 | 4 | Nanoseconds within that second, 0 through 999999999 |
| 178 | 8 | Nonzero dump byte count |
| 186 | 32 | SHA-256 of the complete dump bytes |
| 218 | 32 | HMAC-SHA-256 over bytes 0 through 217 inclusive |

The [installation row](schema-manifest-v1.md#immutable-installation-record-and-compatibility)
defines the order of the fourteen versions. They are schema, source inventory,
catalog, config, key file, envelope, payload, policy, binding, reservation,
time, audit, certificate and cursor. V1 requires fourteen ones. The inventory
digest identifies source declarations. The separate profile must identify the
approved binaries, PostgreSQL build, native catalog baseline, dump and restore
tools, options and privileges. No profile is admitted yet. A missing profile
or null catalog baseline stops product use.

For v1, require every live encrypted record to use the one active version.
Historical key identifiers in the ledger do not select a key for backup.
Reject mixed live versions before capture and again on the isolated target.
Keep the [key ring](key-envelope-format-v1.md), one-time profiles and all
plaintext key material outside the backup. The dump contains private metadata
even when its secret records are encrypted.

## Authentication and input checks

1. Stop the writer and retain both ownership locks. Bind the dump, manifest
   and watermark to one consistent snapshot. Check the held backup location
   against the [target contract](config-target-contract-v1.md). Never replace
   an existing backup or accept a partial pair.
2. On recovery, obtain the expected source environment, account, reviewed
   revision, inventory, profile and selected key ID independently from the
   operator's retained backup record. At capture, retain SHA-256 of the entire
   250-byte manifest, including the tag, in that same independent record.
   Require both the source fields and the selected digest to match. Two valid
   dumps can share every source field and the same watermark. Never take the
   selection digest from the offered pair. Missing records, unapproved
   combinations and unavailable key versions stop recovery.
3. Derive 32 bytes with HKDF-SHA-256. Use the retained 32-byte wrapping
   material as input, the 16-byte environment ID as salt and the following
   concatenation as info. Start with ASCII `aervium/backup-manifest/v1`, append
   one zero byte, then the 12 account bytes and 16 key-ID bytes. Use this
   derived key only for the manifest tag. Compare the full tag in constant time.
4. Apply the separately admitted size and time limits before reading the dump.
   Stream the held file through SHA-256 with an exact byte count and require EOF.
   Never allocate from the declared length. Reject a changed file even if its
   adjacent checksum also changed. Preserve custody of the verified bytes
   through use. A valid manifest supplies no database privileges.
5. Restore only into an isolated empty target. Independently compare the
   restored installation, anchor, key bindings and exact watermark with the
   authenticated snapshot. Admit a non-regressing decision time before any
   new authority is created. Keep the original stopped target unchanged.

## Recovery cases for review

These scenarios extend [the test plan](TDD.md) for PRD-M2-ID-007 through
010. They require installed tests before acceptance.

| Case and input | Required outcome |
| --- | --- |
| M2-BACKUP-001, cancellation during capture | Preserve earlier backups. Reject the partial pair. Verify cleanup and inspect the entire artifact for excluded material. |
| M2-RESTORE-001, valid older dump from a different source or a substituted dump and checksum | Refuse before restore. A valid older backup from the intended source still requires explicit selection. |
| M2-RESTORE-002, two bootstrap keys at snapshot and a later revocation | Preserve principal IDs and policy and trust bindings. Remove both bootstrap keys before issuing exactly one fresh key. Deactivate other users' old keys, delete sessions and replace endpoint and cursor trust. Prove old authority fails and the new profile works before switching targets. |
| M2-RESTORE-002, bootstrap identity missing or replaced by a namesake | Stop without switching. Never select by name or recreate a deleted principal implicitly. Resolve the missing-identity policy in the operator review. |
| M2-ROTATE-001, interruption after ring replacement but before database commit | Retain both versions. Confirm the old committed set remains readable. After a confirmed commit require the complete new set, unchanged record IDs and the older backup still readable using its retained version. |
| M2-ROTATE-002, uncertain commit or missing version | Keep the writer stopped. Inspect authoritative state before further work. Never replay blindly or delete the previous key. A full 16-key ring or exhausted lifetime slots stops rotation before staging. |
| M2-UPGRADE-001/002, migration failure or older binary | Keep the checked pre-migration backup and source record. Permit binary rollback only for an explicitly compatible tuple and inventory. Otherwise require isolated restore and authority reset. |

Restore must persist fresh wrapping material before new writes. Use old material
only to read retained data. Each new encryption needs a confirmed
[reservation](reservation-contract-v1.md) under the fresh version. Preserve
the audit trail, commit the reset and verify the result before switch or bind.
A backup cannot reveal decisions made after its watermark. The reset protects
against reviving credentials from an earlier snapshot.

## Reproduce the public example

From the repository root with the prepared development tools, run
`.tools/venv/bin/python3 -B -m unittest -v tools.tests.test_backup_manifest`.
The [fixture](backup-manifest-vectors-v1.json) stores the body and tag in
lowercase hex for review. The on-disk proposal uses their concatenated bytes.

The example uses ascending octets 0–31 as public input material, 16–31 for
the environment, 48–63 for the key ID and 64–83 for the synthetic revision.
Use account `000000000001`, watermark `(1800000000, 123456789)` and the linked
inventory as committed. Hash ASCII `synthetic build profile v1` followed by one
LF for the profile and use ASCII `synthetic dump v1` followed by one LF as the
18-byte dump. The synthetic profile grants no execution authority.

Go 1.27.5 standard-library HKDF and HMAC produced the example. The Python
tests rebuild the frame independently and exercise changed bytes, every
truncation, a changed checksum, wrong material, incompatible provenance and
time limits. If the inventory changes, review compatibility before replacing
this vector. A passing fixture does not exercise PostgreSQL or prove recovery.

## Rehearse recovery decisions offline

Run `make recovery-check` from the repository root with the prepared Python
and Go tools. The command takes no user data. It runs the Python manifest
tests, then the Go recovery cases in `secretformat`, `statecontrol` and
`recoverycheck`. A failure stops the command. The original
[#420 rehearsal](https://github.com/gonz0w/aervium-core/issues/420) covers the
first three questions.

| Question | Check and expected result |
| --- | --- |
| Which backup did the operator select? | The Python test pins `e5d3cc614bcc89f2414e55163f74e549ff8d45039838793d4cc2c19588f7d816` for the example. An earlier watermark or a one-byte dump change produces a different authenticated frame under the same source key. Both fail the original selection. A matching selection still requires a valid tag and dump digest. |
| Can the retained ring read the committed set? | [TestRecoveryRetainedAndRotatedSets](../../../internal/secretformat/recovery_test.go) rewraps IAM, STS, CA, leaf and cursor records. Of 32 combinations, only the all-old set opens under the old active ID and only the all-new set opens under the new ID. Even with both keys, all 30 mixed sets fail. Losing the old key can leave the new set readable while breaking the retained backup. |
| Can this binary read the installation metadata? | [TestRecoveryRestartCompatibility](../../../internal/statecontrol/recovery_test.go) supplies the example's versions and inventory digest to the restart reader through a fake session. Version `0` or `2` in any field, an altered digest, or a missing or duplicate installation row must cause rollback before the account read. |

### Stage wrapping keys for recovery

Restore and rotation both need the prior keys while adding a new wrapping
version. The [in-memory stage](../../../internal/recoverycheck/keys.go) keeps
the original restart image together with its expected ring and ledger rows.
Use these steps to follow the [synthetic example](../../../internal/recoverycheck/keys_test.go)
in `make recovery-check`.

1. `StageKeys` takes the source image, the retained ring, all wrapping
   lifetimes and attempt counts, one separately parsed addition and the
   distinct key IDs required by backups. The current active ID and every
   required backup ID must already be present. The addition cannot reuse
   retained material or any ID in the ring or supplied history.
2. `Prepare` returns private canonical ring bytes and one proposed registration
   with a zero attempt count. Keep the bytes out of output and logs. In the
   example, slots 1, 3 and 4096 are occupied, so the stage chooses slot 2.
   The 16-entry ring and 4,096-slot history have independent limits. A full
   ring or history stops preparation without evicting a version.
3. `CheckRegistration` compares a supplied readback with that zero-count
   registration, every original ledger row and every expected key. File and
   row order may change. An exhausted old counter stays exhausted.
4. [Plan the replacement records](#plan-the-replacement-records) before
   requesting any reservations.
5. After reservations, `KeyStage.BuildRestore` and `KeyStage.BuildRotation`
   require a readback with the planned ID and slot, unchanged prior rows and
   the exact new attempt count, including failed attempts. They construct
   the candidate below from the same source snapshot.

These are independent checks on supplied data. The caller still needs
trusted backup requirements, fresh generation, native file replacement
and sync, locked history, confirmed registration and actual reservation
evidence. Comparing a ring cannot establish that it decrypts a backup.
The stage never installs key files, registers a lifetime or authorizes a retry.

### Check retained backups before staging

A key ID can match even when the file contains the wrong material. For restore
or rotation with detached backup images, use
[`StageWithBackups`](../../../internal/recoverycheck/backups.go) in place of
`StageKeys` in step 1. Supply the distinct IDs required by the inventory.
Group the single-use restart iterators by the key expected for each backup
from that inventory. Include every backup, even when several share a version.

Each declared ID needs at least one image. Extra groups, duplicate declarations
and empty groups fail. Each image must match the source environment and account
and use the expected active ID. The check opens all signing records (including
inactive keys and sessions), both TLS keys and the cursor key with the original
ring. One unreadable image rejects the entire stage. Historical certificate
expiry does not prevent decryption. Check active trust separately before use.

The [focused cases](../../../internal/recoverycheck/backups_test.go) cover
multiple versions and damage to a later copy. This verifies supplied records
only. Authenticate the inventory and dump separately and check that every
retained copy was supplied. The ID-only path cannot establish readability.

### Plan the replacement records

Use `KeyStage.PlanRestore` or `KeyStage.PlanRotation` with the observed
ring and complete ledger. The [planner](../../../internal/recoverycheck/plan.go)
returns source and destination contexts for retained records, live records
to retire and purposes requiring fresh IDs. It orders existing records by
immutable record ID. Retirement leaves lifetime history intact.

In the [synthetic example](../../../internal/recoverycheck/plan_test.go),
rotation rewraps four user keys, one session and three endpoint records.
Restore retires both bootstrap keys, the session and the old endpoint records.
It disables and rewraps the two other user keys and needs fresh bootstrap,
CA, leaf and cursor material. With six attempts left, only restore fits.

The planner counts one attempt per retained or fresh record and includes
prior consumption against the new version's 2^24 limit. A plan cannot
reserve capacity, permit encryption or authorize a retry. Each operation
still needs independent [confirmed reservations](reservation-contract-v1.md).
The builders derive their own work from the original snapshot, so changing
a returned list cannot change what they accept.

### Build a recovery candidate

The [Core builders](../../../internal/recoverycheck/build.go) construct a
proposed restart state in memory from one detached source image and a set of
already sealed replacements. They use the existing record formats and never
read the proposed backup manifest. Run `make recovery-check` to exercise both
paths with [synthetic inputs](../../../internal/recoverycheck/build_test.go).
The standalone functions accept metadata without a ring. The staged methods
above add ring and lifetime checks before using the same builders.

| Operation | Supply | Core derives |
| --- | --- | --- |
| `BuildRestore` | Rewrapped keys for other users, one fresh bootstrap key, new CA, leaf and cursor records and both public certificates | Remove all sessions and previous bootstrap keys, disable retained user keys, advance the allocation floor and switch each endpoint purpose to its unused slot. |
| `BuildRotation` | All retained credentials and all three endpoint records rewrapped under the new key | Preserve identities, sessions, status, expiry, certificates and endpoint slots. Only the wrapping version and sealed bytes change for each retained record. |

Both paths preserve principals, policies and trust. Each replacement must
match the expected environment, account, record ID, wrapping version and
purpose. Order does not matter for rewrapped records. Missing, duplicated
or extra entries reject the entire change.

Each candidate includes a canonical operator attempt and success record.
The builder checks room for two maximum-size records before constructing
the new state, charges their exact encoded lengths and leaves the export
checkpoint unchanged. It runs the result through the restart assembler
and the comparison below before returning any state.

The supplied decision time, event IDs, new wrapping lifetime, attempt count
and prepared envelopes still need independent verification against locked
history and retained keys. Detached metadata cannot prove that sealed bytes
open to the intended plaintext, that retired IDs and slots are unused, or
that a reservation or transaction committed. These functions perform no
file or database writes and cannot issue a profile or start a service.

### Inspect an interrupted recovery

When the outer commit acknowledgement is lost, keep the writer stopped.
The [detached inspector](../../../internal/recoverycheck/inspect.go) compares
one supplied snapshot with the original stage and attempted change. This
comparison assumes registration, reservations and decision time were already
confirmed and no later operation or export has run.

Use `KeyStage.InspectRotation` or `KeyStage.InspectRestore` with the original
proposal, observed ring and ledger, restart records and all audit rows after
the source's last sequence. Restore also needs the original proposed fresh
authority. The [synthetic cases](../../../internal/recoverycheck/inspect_test.go)
exercise three results.

| Result | Observed state |
| --- | --- |
| `PriorAuthority` | Original identities, encrypted records, endpoint and audit counters, with no new audit rows. The independent registration, consumed attempts and decision watermark remain. |
| `ReplacementAuthority` | The exact proposed replacement, including sealed bytes, updated counters and both canonical operator audit rows in order. |
| `Unresolved` with an error | Neither complete image matches, or required inputs are inconsistent. Keep the target isolated for investigation. |

The comparison cannot authenticate the supplied history or prove a database
commit. No result grants permission to replay, refund attempts, deliver a
credential, switch targets or start a listener. See the
[interruption rules](reservation-contract-v1.md#failure-ambiguity-and-recovery).

### Verify the contents of a recovery image

Matching the proposed ciphertext cannot show whether a rewrap preserved
the original value. Use [`KeyStage.InspectRotationPayloads` or
`KeyStage.InspectRestorePayloads`](../../../internal/recoverycheck/payloads.go)
with the same inputs as the metadata inspector when the staged ring and
the original sealed source records are available. Choose one inspector per
readback. Each consumes the state iterator.

Both methods first check the complete metadata, ledger, ring, audit suffix
and proposed state. They then use the typed readers with the expected record
bindings. A failed check returns `Unresolved` and a generic rejection. No
decoded value, failing record identifier or partial result is returned.

The [active endpoint validator](../../../internal/durableendpoint/endpoint.go)
uses the original account and environment and the observed decision watermark.
It checks the CA self-signature, the loopback leaf chain, all three loopback
names and both private key bindings under the [endpoint contract](endpoint-trust-schema-v1.md).
Both certificates must be valid at that instant. The exact expiry second
already fails. Rotation preserves the chain, so rotating a wrapping key cannot
renew an expired leaf. A completed restore can replace an expired source chain.
If the prior image remains active, its own chain must still pass.

| Observed image | Additional checks |
| --- | --- |
| Prior authority | Open every original credential, CA, leaf and cursor record. Uncommitted replacements need no decryption. |
| Replacement after rotation | Open both sets and require the same signing values by credential ID, the same CA and leaf keys by purpose and the same cursor key. |
| Replacement after restore | Open both sets. Preserve other users' signing values. Reject a bootstrap value matching any source credential, reuse of either old TLS key in either new TLS role, identical replacement TLS keys or an unchanged cursor key. |

The [synthetic recovery cases](../../../internal/recoverycheck/payloads_test.go)
include a validly sealed substitution with the correct record binding. They
also exercise mismatched keys, the leaf expiry boundary, restore after source
expiry, unreadable records and interrupted changes. Run `make recovery-check`
with the prepared Core tools. The comparison covers only the supplied images.
Fresh generation, historical uniqueness, live clock confirmation, backup
provenance, native custody and commit confirmation remain separate. Recheck
validity at actual use. The metadata-only inspectors do not check certificates.

### Compare exported audit records

For detached export copies, [compare audit intervals](../../testing/M2-audit-export-source.md#check-an-audit-interval)
with `--after-restore` or `--after-rotation`. This checks preservation of the
selected history and the next successful operator pair. Add `--expect-pair`
with the two original canonical lines to require an exact match.

When the original stage is available, use
[`KeyStage.VerifyRestoreExports` or `KeyStage.VerifyRotationExports`](../../../internal/recoverycheck/exports.go).
Supply the original ring and ledger readback after reservations, the proposed
change and, for restore, the proposed fresh authority. Supply the first expected
sequence and the before and after copies in `Exports`. The stage selects the
binding and final source sequence and reconstructs both expected rows. The
comparison cannot distinguish proposals with identical audit bytes, authenticate
the copies, prove a commit or verify the resulting authority. Keep the separate
state inspection above for interrupted operations.

### What must change after recovery?

The [comparison](../../../internal/recoverycheck/check.go) reads two detached
images through the existing restart record assembler. The first represents a
stopped writer. The second represents the intended committed state before
export or public requests resume. Match by immutable ID even if row order
changes. Both operations require the same environment, account, principals,
parsed policies and trust bindings, a non-regressing watermark, a different
wrapping lifetime, and room in the pending audit counts for the operation's
attempt and result without advancing the export checkpoint.

| Evidence in the [synthetic cases](../../../internal/recoverycheck/check_test.go) | Isolated restore | Wrapping-key rotation |
| --- | --- | --- |
| Bootstrap user with two keys | Remove both keys and issue exactly one active key above the prior allocation floor. Refuse a missing user or namesake. | Keep both keys, their IDs and their status. |
| Other user keys and role sessions | Keep the other keys inactive and drop every session. | Preserve key status, session binding and expiry. |
| CA, leaf and cursor | Replace all three record IDs and both certificates. Retain history counts for the old set. | Preserve all three IDs, both certificate byte strings and history counts. |
| Retained encrypted records | Check the new active version and retained record identities. | Check the new version across all five purposes, including the live session. |

The example dump contains only text. The comparison uses separate synthetic
record headers and certificate placeholders. It checks the metadata visible
in restart records. It cannot authenticate ciphertext, compare private values,
recover original policy text, verify individual audit events, or establish
which transaction committed. The retained-ring test separately checks typed
payloads. Installed tests still need to prove that old access fails after
restore and that existing access continues after rotation.

An uncertain commit requires inspection with the writer stopped. Keep each
retained backup and its required key together in the retention plan. Store
them separately.

[Schema qualification](https://github.com/gonz0w/aervium-core/issues/110)
and [operator review](https://github.com/gonz0w/aervium-core/issues/111)
must settle the profile bytes, retained record, size cap, command and role
boundaries, publication, switch and interruption handling before adoption.
