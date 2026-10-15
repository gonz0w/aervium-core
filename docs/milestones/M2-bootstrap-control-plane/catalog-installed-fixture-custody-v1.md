# M2 installed catalog fixture custody and launch — v1

Status: Admitted by maintainer merge of
[Core #250](https://github.com/gonz0w/aervium-core/pull/250), canonical
`a6be3fc7f3dc3e3d08ac83e7c702502a0b90e639`, under
[Core #249](https://github.com/gonz0w/aervium-core/issues/249), parent
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
Authority: approved [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md), admitted
[FC](catalog-role-fixture-control-v1.md), [PO](catalog-role-process-owner-v1.md),
[BK](catalog-role-backend-v1.md), [local identity](local-identity-contract-v1.md),
[packet source profile](catalog-native-packet-profile-v1.md) and
[builder upkeep](../../engineering/native-builder-upkeep-v1.md).
[Combined Test Design](catalog-installed-fixture-custody-test-design-v1.md).
[Source and shape review](../../testing/M2-catalog-installed-fixture-custody-review.md).

## Review boundary and trust model

Resolve the installed tools' missing independent hash expectations, target
construction, process/descriptor handoff and host bootstrap together. This is a
private disposable qualification refinement. It creates no product/operator CLI,
public API, durable-runtime format, service privilege or deployed instance.
Maintainer merge permits the described implementation; it supplies **no actual
new executable hash, measured ABI/FD profile or native launch approval**.

The three designed tools remain controller, Owner and observer at their admitted
absolute paths. The frozen worker and B00/R00–R03 bytes remain unchanged. The
controller and peers hold root-owned source/manifest descriptors and walked
ancestors before launch, then revalidate at every admitted source/operation/join
barrier. Root is trusted; path checks are not atomic fexecve and cannot defeat
malicious root restoring bytes during exec. No caller-supplied hash, PID, receipt,
callback or decoded object alone becomes native custody.

Use an independently reviewed **bundle manifest**, a static **installation seed**
and a separately rooted **live target**. Their hashes have an acyclic direction:
reviewed build receipts → bundle; bundle → seed; bundle + seed + actual held
server/socket/process/source records → live target. The bundle does not contain
its own digest, a seed digest, target digest or bytes derived from running tools.
Executable expected digests come from reviewed builds, not hashing the installed
file and treating its observed value as an expectation. No tool embeds the hash
of a sibling that in turn embeds its hash; there is no recursive build equation.

The host pins bundle and seed bytes before first collection execution. Root
constructs the live target from its independently held resources before launching
Owner/observer. A child's claimed target/hash/PID cannot replace that root record.
The live target file is a comparison artifact; its JSON is not a serialized
process handle or a permission that can be reopened on another guest.

## Canonical files and inclusive limits — LC01

Use the existing canonical ASCII JSON/LF rules: sorted unique keys, exact known
key sets, minimal positive/nonnegative integer tokens, no floats/exponents,
escapes, whitespace variants, BOM, duplicates, trailing data or unknown fields.
Validate bytes/structure before allocating variable containers. All digests are
64 lowercase hex characters, source revisions 40 and fresh identifiers 32.

| Artifact | Fixed path / bound | Structural cap |
| --- | --- | --- |
| Bundle | `/usr/local/share/aervium-schema-role/launch-v1.json`; <=16384 bytes | depth 5, nodes 256, entries 16/container, strings 128 bytes |
| Seed | `/usr/local/share/aervium-schema-role/seed-v1.json`; <=16384 bytes | depth 6, nodes 512, entries 16/container, strings 256 bytes |
| Live target | `/var/run/aervium-schema-role/target-v1.json`; <=8192 bytes | depth 5, nodes 256, entries 16/container, strings 128 bytes |
| Custody digest material | internal canonical bytes <=32768, <=64 sorted unique records | depth 4, nodes 2048, entries 64/container, strings 256 bytes |
| Host admission | one canonical LF frame <=512 bytes plus immediate clean EOF | depth 2, nodes 16, six exact entries, strings 64 bytes |
| Root candidates | exactly two LF frames, <=2048 each, <=4096 lifetime | depth 5, nodes 128, entries 11/container, strings 64 bytes |

Files are regular, single-link and opened no-follow/close-on-exec with retained
safe ancestors. Bundle/seed are root/GID 0, mode 0444, root/GID-0 ancestors with
no non-owner mutation, set-ID or unadmitted ACL/flags. Require exact metadata and
byte/digest continuity at opening, before/after launch, every operation and join.
Read at the byte cap plus one; EOF, claimed size and actual bytes must agree.
Reject symlinks, hard links, special files, substitution, path aliases and stale
instance IDs. No search, alternate directory, user HOME or environment path.

The live target is root/socket-GID mode 0440, under root/socket-GID directory
0550. Its only group readers are the admitted writer/migrator/postgres peers.
Create exclusively under the held root namespace, fully write/fsync/close and
freeze directory/file metadata before the first helper launch. No overwrite,
retry, fixture reuse or public diagnostic copy. These are **admitted target-file
permissions**, distinct from root/GID-0 executable custody; native ACL/edge and
partial-create/close evidence is required. No target permission relaxes the
admitted identity/public registry policies.

## Bundle manifest — LC02

Exact top-level keys: `format`, `version`, `candidate`, `go`, `target`, `tools`,
`packet_profile_sha256`, `observer_budget_sha256`, `dependency_receipt_sha256`,
`source_inventory_sha256`, `notices_sha256`. Fixed values are
`aervium-catalog-launch`, 1, Go `1.27.2` and `freebsd/amd64`.

`tools` has exactly controller, owner, observer, worker and launch_env. Each row
has exactly `path`, `bytes`, `sha256`, `source_receipt_sha256`; bytes is 1–33554432.
Paths are the four admitted `/usr/local/libexec/aervium-schema-role-*-v1` paths
and `/usr/bin/env` for launch_env. Stream hashing through <=65536-byte scratch;
this limit does not authorize loading 32 MiB binaries into each process.
Controller/Owner/observer/worker leaves retain root/GID 0, 0555, link count one.
Base env has independently reviewed native package/source/binary/library and
metadata evidence; a source snapshot or the manifest row alone cannot admit it.

The worker row preserves the reviewed 14323979 bytes and SHA-256
`c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603`
until a separate worker replacement review. Its source receipt may be the older
frozen build; the top candidate identifies the new-tools bundle build. Reconcile
all per-tool copied sources, isolated module/import/archive/license graph, build
flags, compiler and notices with their own receipts. CGO stays disabled; the
admitted pgx graph remains isolated from the product module.

No new controller/Owner/observer/env binary authority is supplied here. The
review template leaves them unbound; nulls/placeholders are **not accepted by
an eventual runtime parser**. Synthetic examples are shape/budget evidence only.
Matching native packet/credential/FD and observer budget evidence is required
before **catalog collection**. Its expectation cannot be filled from whatever
was just observed. Review of a source-derived profile/measurement plan is distinct
from its actual result; the staged admission sequence below permits reviewed
measurement candidates without pretending that measurements already passed.

## Static installation seed — LC03

Exact top-level keys: `format`, `version`, `launch_manifest_sha256`,
`preparation_receipt_sha256`, `source_inventory_sha256`, `database`, `files`,
`identities`, `groups`, `native_profile_sha256`. Format is
`aervium-catalog-seed`, version 1. It binds **this still-held installation**, not
a previously stopped guest's preparation receipt. A receipt digest records
provenance; the same concrete preparation/VM lease must also be live.

`database` has exactly name `aervium_fixture`, port 55434, socket path
`/var/run/aervium-schema-fixture/.s.PGSQL.55434` and admitted PGDATA
`/var/db/aervium-schema-fixture`. No connection-string/alternate address field.
Explicit disposable admin setup uses admitted SQL/package/HBA/ident requirements,
then stops every admin/fault connection and the setup server before collection.
PGDATA is an already provisioned fixture; the collection controller runs neither
initdb nor psql/DDL/migration. Missing or wrong preexisting state rejects.

`files` has exactly hba, ident, postgres_config, pgdata, passwd, group, nsswitch,
pwd_db, getent. Fixed paths are PGDATA's `pg_hba.conf`, `pg_ident.conf`,
`postgresql.conf`, PGDATA itself and the five admitted identity sources.
Every row has exact `path`, `kind`, `device`, `inode`, `uid`, `gid`, `mode`,
`flags`. Regular leaves additionally have `bytes` and `links` (exactly one);
content leaves additionally have `sha256`. Directory rows have **no bytes,
links or content digest**: PostgreSQL may legitimately change directory size/link
counts while using the same held PGDATA inode. Bind directory device/inode,
owner/group/mode/ACL/flags and walked edges instead; this grants no recursive
contents/cross-directory replacement authority.
Device/inode are nonnegative/positive <=signed-int64 max, ownership IDs <=int32
max, mode is decimal permission bits without file-type/set-ID bits, flags zero.
Filesystem
kind is checked independently against the descriptor's native stat; JSON cannot
assert it. No recursive PGDATA listing, file content dump or directory hashing.

For passwd/group/nsswitch, reuse exact 0644 root/GID-0 public-text grammar/caps.
For **pwd_db**, kind is `metadata`, bytes 1–8388608, mode 0644 root/GID 0;
there is **no sha256 field** and no read/hash/parse/copy of its contents.
Never open master.passwd or spwd.db. For getent, retain its admitted fixed
root-owned executable policy and independent native receipt. Content/metadata
checks cannot replace actual bounded non-root libc observations.
HBA/ident/postgres_config are postgres/private-primary-GID 0600 regular leaves,
1–65536 bytes, under postgres-owned 0700 PGDATA with no non-owner mutation.
Root holds/revalidates them; ordinary peers do not gain PGDATA access. Target
sealing preserves their concrete held source records, not just text hashes.

`identities` has exactly controller, runtime, migrator, postgres. Each has exact
`name`, `uid`, `gid`, `groups`. Controller is root UID/GID 0 and exactly group 0;
other accounts are postgres, aervium and aervium_migrate with distinct nonzero
IDs and their complete admitted group sets. `groups` has exactly operator and
socket GIDs. Apply admitted private-primary/effective-membership rules, not
subset matching: writer/migrator each private + operator + socket, postgres
private + socket. Kernel real/effective/saved IDs and taint must independently agree. Installed
libc/getent observations run only as the admitted non-root peers. The root
controller uses its distinct kernel/public-inventory profile and invokes no root
getent/libc account lookup that could open privileged password databases. Root remains a distinct profile, not an
exception to ordinary-peer rules. Stress-test 15/16 SCM_CREDS2 groups separately;
it does not enlarge the exact ordinary-peer sets.

## Same-lease preparation and restricted host entry — LC04

Compose preparation and qualification only inside a future reviewed concrete
host supervisor. Register its strong lease before VM/key/transport acquisition;
retain the BU custody deadline and actual live handles across the internal stage
transition. After preparation and explicit fixture setup, revalidate packages,
fresh audit, installed library/tool files, image/source/manifest/seed bindings,
peer inventories and every admin connection/process join on **that same guest**.
No stopped receipt, guest address, SSH alias or returned boolean transfers custody.
Standalone `catalog-builder.py prepare` continues to tear down and supplies no
live handoff. Do not change its default into collection or resume a partial run.

Use sequential credentials: revoke the setup key and confirm no bootstrap/admin
key or alternate authentication remains; install a new private collection key
only after setup has joined. Record exact key policy privately. Restrict PTY,
forwarding, agent, X11 and user rc, deny user-environment injection and accepted
client environment, and use instance-pinned host keys, batch authentication and
an explicit private host SSH config. No accept-new, ambient config/agent or
arbitrary remote command. No new host/system service or runner is involved.

**Admitted refinement to FC's direct controller forced command:** authorize only
this literal, non-interpolated command:

```text
/usr/bin/env -i -C / PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/local/libexec/aervium-schema-role-controller-v1
```

The base env prefix supplies the exact three-entry environment and Dir `/`
**before Go initialization**. Source review shows OpenSSH otherwise builds
USER/HOME/etc and executes the forced command through the login shell. Bind the
actual sshd/login-shell/env execution chain, sources/package/library hashes,
argv/env/Dir, no-user-rc policy and inherited-FD inventory in native admission.
The literal prefix adds no shell syntax, search, caller substitution, login-class
or verbose env option. It selects an absolute executable; it is not shell-free
SSH or a protection against malicious root. Base env is an explicit reviewed
launch dependency, not a new package/module or an implicitly trusted wrapper.
Core #250 admits this fixed prefix as design. Actual binary/source/SSH entry
measurement remains separately required; the old direct-path wording does not
supply installed execution evidence.

## Host admission and retained deadlines — LC05

The trusted host source derives expectations from reviewed signed build records,
not caller parameters. On the already-owned restricted SSH channel, send exactly
one canonical frame with keys `kind`, `version`, `fixture_id`,
`launch_manifest_sha256`, `seed_sha256`, `deadline_unix_ns`, then clean stdin EOF.
Kind is `fixture_admit`, version 1; no argv/environment credential/hash options.
Frame values are bindings of the held host lease, not bearer tokens or reusable
native permissions. SSH authentication and the trusted host source remain
independent requirements; a syntactically valid frame supplies neither.

The host's original <=30-second monotonic collection wall begins before the
controller launch and may not be renewed. Root starts its own <=30-second wall
before reading stdin; startup-frame/EOF parsing gets <=one second within it.
The serialized deadline can only tighten that original root wall. Missing/extra/
late/oversized frames, EOF uncertainty or clock disagreement reject and start
held teardown. Independent host expiry still terminates only owned handles/VM.
No timeout/forced-close return invents reader/transport/process joins.

Each peer's original <=five-second bound starts before its source/packet/Start
acquisitions, is limited by the remaining outer wall and persists through C,
worker/Owner/observer cleanup. Existing permits tighten it; no replacement timer,
connection, PID query or observer may renew it. The host header does not replace
per-peer cancellation or permit messages.

## Owned server and sealed live target — LC06

Root accepts the independently pinned bundle/seed and checks its own source and
kernel profile before any server/helper Start. It retains the actual source and
namespace descriptors, validates the seed's static prepared state, then launches
exact `/usr/local/bin/postgres -D /var/db/aervium-schema-fixture` as the captured
postgres identity with explicit setgroups/GID/UID, Dir `/`, the three-entry env,
no ExtraFiles/shell/rc/daemonization. The server executable/libraries and native
options come from separately reviewed PostgreSQL admission/preparation receipts.
Reserve/record Start, process, pipes and Wait before launch; keep the actual
foreground postmaster handle. A postmaster.pid file or FindProcess of a parsed
PID never constructs this ownership. Initial readiness/socket observations are
bounded and cannot stand in for the retained process and target checks.

Server stdout/stderr use independent bounded private pipes, <=131072 combined
bytes for the entire collection/server teardown. Overflow/error/inherited-pipe
uncertainty fails. No server diagnostic is forwarded to root stdout/stderr or
parsed as an alternate PID/authority. Stream only bounded hashes/counts to public
evidence; actual private logs do not become ordinary diagnostics. Initial/admin
setup is outside the four worker/observer opening slots and must have fully
stopped before this server's collection phase.

The live target's exact keys are `format`, `version`, `fixture_id`,
`launch_manifest_sha256`, `seed_sha256`, `server`, `socket`, `source_custody_sha256`,
`native_profile_sha256`. Format is `aervium-catalog-target`, version 1.
`server` has exactly `pid`, `lease_id`, `uid`, `gid`, `groups`, `exe_sha256`;
`socket` exactly `path`, `lease_id`, `device`, `inode`, `uid`, `gid`, `mode`.
PID comes only from the recorded Start/process record; fresh lease IDs identify
retained objects. Socket is the fixed seed path, actual socket kind, postgres UID,
socket GID and mode 0770; record its observed native dev/inode. Group sets and
integers obey the seed bounds. source_custody_sha256 binds canonical digest material with exactly `format`
(`aervium-catalog-custody`), `version` (1) and `records`: <=64 path-sorted unique
source/ancestor/socket rows using the seed row shapes and actual observed
continuity. Only fixed source/namespace paths and their walked ancestors are
permitted; directory/socket/metadata rows have no content digest. This material
is private and remains within the table's byte/structure limits. pwd.db remains
metadata-only. These detached
records are a digest input, not replacements for open descriptors/held processes.

Seal once after server/socket/source guards and before any helper; retain both
the private file and root's expected bytes/digest. Every root permit/operation/
join revalidates actual held target/source/kernel records. Peer/observer can read
the root-owned group-readable target comparison file and root-owned bundle, but
cannot create/alter them. They compare manifest digest to the target field and
actual target digest to **authenticated root admit**. No provisional file parse
or matching JSON alone admits work. Root's expected target is constructed from
its real held records, never taken from a peer's reported digest. Keep dynamic
PID/socket details private and do not commit real instance descriptors.

## Fixed children, fd 3 and completion — LC07–LC09

| Process | Fixed argv beyond absolute path | Credentials / inheritance |
| --- | --- | --- |
| Controller | none | distinct root profile; stdin admission, bounded stdout; no inherited bridge |
| Owner | runtime or migrator, original minimal positive Unix-ns deadline | selected exact non-root OS peer; explicit controller setgroups/GID/UID; fd 0/1/2 plus one fresh child packet endpoint as 3 |
| Observer | runtime or migrator, original minimal positive Unix-ns deadline | exact postgres identity/groups; controller-only override; separate fresh fd 3 |
| Frozen worker | aervium_runtime or aervium_migrator, original deadline | Owner's already checked peer; no ExtraFiles, credential override or custom SysProcAttr |

All children get exactly PATH=/usr/bin:/bin, LANG=C, LC_ALL=C and Dir `/`.
Numeric argv only tightens time and selects the fixed admitted peer; it supplies
no identity authority. No role/path/hash/database/PID override flag is added.
Observer workload PID is only the root-held worker PID in its existing admit
packet, never argv or an independently looked-up message PID.

Root registers the pair and both originals before option/wrapper/Start work;
preserves the child original until Start outcome, passes only it as fd 3, then
closes the parent copy on either outcome. Track original and FileConn duplicate
separately. Child marks received fd 3 CLOEXEC before any application child Start, validates type/options/expected kernel parent/source/profile, records its
original/duplicate and confirms original close. Record Go runtime descriptors
separately. Never pass manifest/seed/target/source/key/lock/parent endpoint into
worker or observer. No pointer to a local pair or Close nil proves a child copy
has gone; process/EOF/Wait and native FD observations remain independent.

Owner/observer reads are provisional until the fresh route, kernel-captured
launching parent, trusted controller source/profile and root admit bind target,
fixture, attempt, peer and original deadline. Do not change admitted seven-packet
Owner protocol or its 1024/8/8192 budgets. Observer admit/EOF and stdout rules,
4096 RX/2048 TX/1024 body/64 frame budgets remain distinct. No root profile can
be inferred from payload IDs, same-UID membership or a reconstructed PID route.

Keep the admitted full Owner joined/EOF/observer/observed predicate. Root starts
only one observer after actual worker joins + Owner joined/EOF and cannot start
the next peer until helper/observer/source/kernel/bridge joins for the current
peer are independently complete. At most four collection opening attempts, one
active connection, no retry; failed reservations remain consumed. A local pair
cap permits overlapping held Owner and observer endpoints, not extra attempts.
Signal only retained live process handles; never worker/observer PIDs parsed from
frames. OS observer absence is still only ESRCH after all its client joins, with
PID-reuse ambiguity retained and no recursive observer.

## Provisional artifacts and final teardown — LC10–LC12

Owner stdout is exactly one original role slice <=1005 bytes under its admitted
limits/semantic golden. Root validates it independently after full helper/worker/
observer/bridge/source/kernel joins. It may emit a provisional candidate frame
with exactly kind `candidate`, peer runtime/migrator, `sha256`, `slice`.
`slice` is the original JSON object, independently reencoded/validated against
its own 1005-byte/depth-4/103-node/11-entry/28-byte-string limits; the outer wrapper
cannot enlarge those limits. Require exact slice digest/golden and runtime then
migrator order. No raw PID/source/key/SQL/error metadata. Controller stderr is
always empty. Failure produces nonzero exit and no additional diagnostic frame;
an earlier provisional candidate never becomes final acceptance.

Root seals/retains candidates until its own server process/standard pipes,
helper/observer/bridge/watch/source/target/namespace obligations are joined.
Stop only the held live foreground postmaster; exact Wait and socket/source
cleanup must be observed. Its Wait cannot establish descendant absence; uncertain
native cleanup stays rooted for independent outer VM teardown. No finalizer,
false rollback/cleanup assurance, GC release or late nil revival. Root may return
zero only after its complete local predicate, still within the original bound.

Host independently requires two exact candidates, root/SSH clean EOF, zero Wait,
all host readers/writers/watches and final source guards. It then tears down the
actual owned disposable VM/transport/key and joins every host obligation. Only
**after** this may it publish sanitized native receipt/candidate digests. Guest
exit/death cannot join host callbacks. Failure in either peer or any teardown
suppresses the whole receipt; retain original failures and uncertain recovery
files. Recheck unchanged immutable image/source inputs after teardown. No stopped
snapshot/partial transaction is resumed; retries require a new, fully qualified
attempt after all previous obligations are independently resolved.

## Implementation and native admission

If actual source hashing/FD/process work cannot meet the original five/30-second
bounds, record failure and seek a reviewed profile change. Do not substitute
stat-only checks, timer renewal or a claimed fast path without matching authority.

After maintainer admission, deliver the three tools, concrete source/kernel/target
and launch custody, fixed environment/FD/stdio protocols, independent fault tests,
source/module/license/toolchain/build/scan receipts and host supervision composition
as one coherent approved implementation batch where feasible. Keep the worker
frozen. Split only for repository/risk boundaries or actual required admission.

Use these distinct admission levels to avoid requiring a measurement to exist
before the reviewed experiment can obtain it:

1. This design merge permits implementation/build only; all new binary authorities
   remain absent and no execution is authorized by a template or vector.
2. Review the next exact signed source/build/module/license/binary candidate,
   source-derived ABI/FD/SSH/environment/target budgets, current advisory admission
   and bounded measurement plan before **any new guest execution**. Include the
   measurement harness/test binary as its own independently reviewed artifact.
   No automatic broad native dispatch or unreviewed test binary is allowed.
3. Execute only the separately admitted measurement scope in fresh disposable
   fixtures. It may establish actual packet/credential/rights/FD/environment/
   installed-entry observations; it grants no catalog/release claim. Test seams
   stay explicitly synthetic where they substitute target/authority. Match actual
   candidate entry/FD/source guards before permitting database opening; missing
   or mismatched primitive evidence stops collection and retains failure.
4. Catalog collection requires the same reviewed candidate plus matching primitive
   measurements, live preparation/source/target/process custody and actual entry
   guards. Then qualify two fresh installations with different actual role OIDs
   and full LC/FC/PO/BK/RS/C/M/resource/teardown lanes. Component measurement success
   does not satisfy the complete installed fixture or runtime profile.

No native execution happened in the design review. Missing binary/admission or
measurement authority at its required stage blocks progress; synthetic examples,
cross-builds, nil Close or a claimed measurement cannot fill it. Broader #76, schema #110, live
identity #106, runtime/startup/operator/public/browser/performance/release gates
stay open. AWS and dedicated AMD64 performance remain deferred. No new tracking
automation, workflow, service, runtime module or live-system change is proposed.

## Byte boundary implementation

[Core #251](https://github.com/gonz0w/aervium-core/issues/251) groups the complete
private manifest/seed/target/custody/admission/candidate byte-binding and stream
comparison boundary with independent faults. [Component evidence](../../testing/M2-catalog-installed-bindings.md)
distinguishes these comparisons from the independently risky privileged native
source/kernel/descriptor/sealing/process and same-VM supervisor composition.
No new executable or exported authority API is introduced by those comparisons.
Required native binary/profile/measurement review and full installed qualification
still precede catalog claims.

The [root source/sealing batch](../../testing/M2-catalog-installed-sources.md),
[Core #253](https://github.com/gonz0w/aervium-core/issues/253), implements fixed
source/descriptor/ACL/content/root-public-inventory and exclusive target-file
custody as private components. Portable faults and native source/cross review
do not admit actual native filesystem/entry execution or create a held server/
socket/parent/driver/VM. Runnable tool/process/FD/supervisor composition and exact
binary/profile/native measurement gates remain separate.

[Root process/fd-handoff components](../../testing/M2-catalog-root-processes.md), Core #255, add low-level fixed Owner/observer launch, actual owned process/stdio/route joins and bounded foreground supervision. No installed caller or actual PostgreSQL source/library/target/process and native entry/profile/measurement authority is supplied. Full worker/peer protocol, controller and same-VM composition remain open.

[Packet dialogue integration](../../testing/M2-catalog-packet-dialogues.md), Core #257, adds independent root/Owner endpoint machines, worker acknowledgement/Wait cleanup and distinct observer admit/EOF comparison. It supplies no installed caller, native parent/source/profile, observer SQL/OS absence, opening-slot controller, PG target/server or same-VM authority.

[Two-peer root controller](../../testing/M2-catalog-controller.md), Core #259, integrates local source/seal/server/helper/packet/observer lifetime, opening reservations and terminal candidate suppression through an explicit host/synthetic constructor. It adds no installed caller/native entry/PG source-library-socket or same-VM authority; those separate admission/measurement and full qualification gates remain open.

[Core #261 exact primitive candidate](../../testing/M2-native-packet-measurement-candidate.md) supplies source/build/binary/plan review for the narrow single-process packet experiment. Its explicit same-lease preparation mode does not admit installed helpers or catalog collection; actual measurements and all remaining native entry/host/fixture gates stay separate.
