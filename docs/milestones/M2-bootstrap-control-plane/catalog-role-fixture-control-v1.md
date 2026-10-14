# M2 protected-role fixture control — v1

Status: Admitted by maintainer merge of [Core PR #240](https://github.com/gonz0w/aervium-core/pull/240),
2026-10-13, revision `f099fb17fc8593c31f31e52a6e381c5e0ab5d7cb`, under
[Core #239](https://github.com/gonz0w/aervium-core/issues/239), parent
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
[Host implementation evidence](../../testing/M2-catalog-role-fixture-integration.md)
under Core #241 remains separate from native executable/profile admission.
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
Authority: approved [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md), admitted
[process owner](catalog-role-process-owner-v1.md),
[backend](catalog-role-backend-v1.md) and
[local identity](local-identity-contract-v1.md) contracts.
[Combined Test Design](catalog-role-fixture-control-test-design-v1.md).
[Source review](../../testing/M2-catalog-role-fixture-control-review.md).

## Complete review boundary

Resolve the owner contract's missing native bridge, privileged observer and
independent fixture supervisor together. These are private qualification tools,
not product launch APIs, operator commands or ordinary service privileges.
Admission of this proposal permits implementation; it does not admit a native
binary, installed fixture, syscall/ABI profile or successful collection.

The first proposed native profile remains disposable FreeBSD/amd64 with
PostgreSQL 18.6, the two existing OS/database peers, one exclusive peer slot,
<=four database opening attempts/connections and <=one active database connection.
The historical Python/SSH/su/psql fixture verifier does not implement this bound;
leave its source, receipts and historical limitations unchanged. No VM reuse
before separately reviewed inherited builder upkeep under
[Core #76](https://github.com/gonz0w/aervium-core/issues/76).

## Fixed launch and outer custody

An independent host supervisor owns a fresh VM process, private SSH transport,
instance-specific pinned host key, temporary authentication key and guest/cluster
lease before collection launch. It invokes only the root-owned installed guest
controller `/usr/local/libexec/aervium-schema-role-controller-v1`. The disposable
key's authorized command is that exact path, with no PTY, forwarding or agent.
No accept-new host keys, ambient SSH configuration, arbitrary remote command or
caller-supplied process/teardown callback is authority. Installation/profile
review must establish these restrictions and bind the key to this VM instance.

The root controller owns the PostgreSQL target, socket/HBA/ident, captured peer
inventories and all new child/process/descriptor obligations. It launches
`/usr/local/libexec/aervium-schema-role-owner-v1` once per selected peer using
explicit credential UID/GID and the complete reviewed supplementary group list;
setgroups must run, not inherit root's groups. This credential override is allowed
only for this new root-controller launch. The peer Owner still launches the
unchanged worker without ExtraFiles or credential/SysProcAttr overrides.

All three new installed tools use the existing worker's safe source-custody
policy: root/GID 0, regular single-link leaf 0555, walked safe ancestors,
retained close-on-exec descriptors, independent expected digest/length and
pre/post launch, operation and cleanup revalidation. Each needs a separately
built, reviewed source/module/license/toolchain/binary receipt before native
entry. No expected hashes for new tools are supplied by this proposal. Path exec
plus checks retains the admitted trusted-root limitation; it is not atomic
fexecve or protection against malicious root restoring an altered binary.

Kernel real/effective/saved IDs, complete groups and taint checks remain required
for controller and peers. Root is allowed only in the distinct fixture controller
profile, never in the admitted ordinary-peer profile. The owner helper receives
only fd 0/1/2 plus one bridge fd 3, fixed argv (path, peer, original absolute
Unix-nanosecond deadline), Dir `/` and exactly PATH=/usr/bin:/bin, LANG=C, LC_ALL=C.
Its worker inherits only fd 0/1/2. Record Go-created runtime descriptors separately
from inherited descriptors; source/key/lock/bridge descriptors cannot leak into
that worker. Record every partial acquisition before initiating Start.

## Concrete authenticated bridge

For each attempt the controller creates one fresh anonymous AF_UNIX
SOCK_SEQPACKET pair, close-on-exec and nonblocking, with
LOCAL_CREDS_PERSISTENT enabled and read back on both receiving endpoints before
launch. The single child endpoint is passed as fd 3 only to the owner helper;
parent copies are closed after Start on either outcome. The helper immediately
marks fd 3 close-on-exec. Wrap endpoints as deadline-capable Unix packet connections;
record and close both original and net.FileConn-duplicated descriptors. There is
no filesystem listener, network address, password or bearer-token authority.

Every received data packet must carry exactly one kernel SCM_CREDS2 record.
Validate its version, exact native layout/length, sender PID, real/effective UID
and GID and complete group inventory. On the root side bind PID to the retained,
not-yet-reaped owner process and its captured peer profile. On the helper side
bind the root sender to its kernel-captured launching parent, inherited fresh
endpoint and trusted installed-controller source/profile. The controller does
not fork or transfer its endpoint. Parent death, Wait completion or route teardown
invalidates the route permanently. Never authenticate through a lookup of a
message PID, a payload assertion, same-UID membership or a reconstructed PID route.
Saved IDs/taint/source checks are independent of message credentials.

The reviewed FreeBSD source caps reported groups at 16. Require complete captured
inventories of 1–15 groups and exact equality; reject a 16-group report or larger
inventory because truncation can hide additional groups. No compatibility fallback
to LOCAL_CREDS, legacy SCM_CREDS, euid-only checks or unauthenticated packet I/O.
Native admission must measure constants, cmsg alignment, sockcred2 variable layout,
group ordering and actual credential behavior on the exact guest kernel/patch.
The primary source snapshot is not that measurement.

Use fixed receive scratch of 1025 payload bytes and 512 ancillary bytes; accept
<=1024 canonical LF-terminated bytes per packet. Reject MSG_TRUNC/MSG_CTRUNC,
unknown/duplicate ancillary records, wrong lengths/version/padding, missing
credentials and zero-length data packets. Distinguish clean write-half shutdown
from an empty datagram using native-qualified recvmsg semantics. Parse before
allocating variable containers: existing canonical-byte rules, depth <=2,
<=32 nodes, <=10 entries per container, <=64 bytes per string, exact key sets.
At most eight packets and 8192 accepted payload bytes in each direction for the
whole attempt, including failure; no reset per operation. Overflow fails without
retaining raw data or diagnostics.

SCM_RIGHTS is forbidden, but rejection alone does not close descriptors recvmsg
may have installed. Record, set close-on-exec and close every identifiable bounded
received descriptor before returning failure. Ancillary truncation or uncertain
rights accounting requires process/fixture teardown, never release or success.
Qualify this cleanup under FD floods and concurrent launch; do not infer native
leak freedom from a parser test or Go's platform CLOEXEC path alone.

## Packet grammar, deadlines and Owner completion

All packets have exactly kind, seq, fixture_id, attempt_id and peer, plus the
kind-specific keys below. IDs are fresh 128-bit lowercase hex strings generated
before launch; entropy failure rejects. They identify a held lease/attempt and
are not reusable permissions. Peer is exactly runtime or migrator. Sequences are
minimal nonnegative integers, consecutive independently in each direction.
Target_sha256 is the exact reviewed complete fixture-target descriptor digest;
it includes this installation's held socket/server/HBA/ident/source/profile
binding. A digest reported by the child cannot replace the expectation.

| Direction / order | Kind-specific keys and meaning |
| --- | --- |
| Root first | admit: deadline_unix_ns, target_sha256. Bind the fresh route, original deadline and held target before starting the worker. |
| Owner after validated worker ready | opened: backend_pid. Bind the positive minimal int32 ready PID once from the source-qualified worker, before command 0; never from caller Finish metadata. |
| Owner before each 0/1/2/3/C | permit: command, deadline_unix_ns. Exactly five ordered requests; each carries the effective context deadline. |
| Root response to each permit | permitted: command, deadline_unix_ns. Acknowledge the same command and a deadline no later than requested or the retained original. No speculative command write before acknowledgement. |
| Owner after C, client joins and revalidation | joined: backend_pid, deadline_unix_ns. Must match the held ready PID and latest effective bound, then shut down the owner write half. |
| Root after full absence proof | observed: backend_pid. Same held PID; then shut down the root write half. |
| Either direction once, terminal | failed: code. Only fixed code observation, query or cleanup; no strings from errors, names, SQL, PID lookup or raw data. No further work or success. |

Successful traffic is seven packets each way; one terminal failure fits the
remaining eighth slot. Receipt of an out-of-phase/extra/replayed/cross-attempt
packet, credentials mismatch, early EOF or I/O/close failure irreversibly fails
the attempt. Message content supplies no authority independent of the fixed
trusted sender's source, kernel profile, live route and held resource records.

The root's original monotonic context starts before source checks, allocation or
Start and is <=five seconds. The helper's serialized wall deadline can tighten
but never renew it. Each permit reduces the root bound by the earlier remaining
absolute deadline, without extending its monotonic timer; root acknowledgement
can tighten the helper again. Clock disagreement can only reject/tighten.
This handshake covers the Session's four earlier Query contexts and C. Helper
Read/Write/Finish and bridge watches retain the effective shared cancellation;
a canceled context emits terminal failure if possible and begins held teardown.
Cancellation races never produce an artifact even if observed was already sent.
No observer starts after the retained shortened deadline expires; no new timer,
replacement connection or cleanup success after expiration.

The concrete Owner intercepts the independently validated ready record and binds
its private PID to the root record. Finish rejects caller PID zero/mismatch or
non-graceful completion as terminal failure. A joined message can be emitted only
after real Start/zero Wait/ProcessState, C writer EOF, clean stdout/stderr EOF,
zero stderr bytes, every reader/method/watch/endpoint join and final worker
source/kernel checks. A Session closed marker or caller boolean cannot produce it.

Finish then awaits observed and clean root write-half EOF, joins all bridge I/O
and watches, closes every bridge descriptor and revalidates source/identity while
the effective deadline is live. Only then may it return nil. Failure follows the
admitted join-or-held rule, never an early timeout return with live obligations.
The root starts its observer only after joined plus confirmed owner write-half
EOF. It retains the helper process/standard pipes and root endpoint until the
helper's bounded candidate output, clean EOF, zero Wait, reader/endpoint joins
and source checks also finish. The helper publishes a candidate only after
Collect and Session cleanup success, including cancellation-watch joins; root
independently validates exact role/golden/provenance bytes. Neither observed nor
Finish nil alone publishes a native receipt.

## One-shot privileged observer

Use a new private isolated binary at
`/usr/local/libexec/aervium-schema-role-observer-v1`. Keep the existing worker,
B00/R00–R03 bytes and reviewed binary authority frozen. The new observer has its
own reviewed source/lock/notices/build receipt using the already-admitted pgx
graph; no product driver or pool. The root launches it as the captured OS postgres
identity with exact groups, the three fixed environment entries, Dir `/`, no
shell/su, and a separate authenticated fd-3 packet pair under the same kernel and
source rules. One root admit packet additionally includes the held worker
backend_pid, target_sha256 and effective deadline; shut down root write half.
The observer requires that packet and EOF before any dial and sends no bridge
response; stdout is its bounded result protocol. Track/join all those endpoints.

Connect once only to the fixed Unix socket/database as postgres using the held
local peer HBA; no password exchange, environment fallback, DNS, alternate auth,
pool, prepared cache, automatic retry or cancel connection. Raw pre-decode guards
must admit only its distinct startup/setup/result/rollback shapes; existing R
allowlists cannot be relabeled observer evidence. Fixed read-only transaction and
remaining-time statement/lock timeout setup precede the sole workload SQL:

```sql
SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = <backend_pid>::pg_catalog.int4) AS backend_present;
```

Only the already-bound positive minimal int32 PID substitutes that slot. One
fresh transaction executes this query once, so there is no stale repeated stats
snapshot or polling SQL. Require exactly one column backend_present, bool OID 16,
text format, one non-null `f`, SELECT 1 and Ready T; then acknowledged ROLLBACK,
Ready I, sticky raw close history and driver CleanupDone. `t`, missing/extra rows,
NULL/coercion/unknown frames, setup/timeout/rollback/close errors fail. Set explicit
pre-decode RX/TX/frame/metadata caps derived from these fixed bytes during reviewed
implementation; native entry is blocked until that source-bound budget table and
independent exact/one-over tests exist. No observer workload outside this query.

Observer stdout is exactly three canonical frames: ready with its private backend
PID, absent with backend_present false, closed after its driver cleanup. Bound each
frame <=512 bytes, total <=1536 and count three; apply canonical rules and reject
extra keys/frames, stderr, errors and early EOF. Root independently joins its
Start/process/zero Wait/standard and bridge pipes/readers/watches, revalidates
source/credentials and checks its server PID with non-signalling kill(pid, 0).
Only ESRCH qualifies absence; alive/reused/inaccessible/ambiguous fails, no retry,
signal or recursive database observer. Native evidence must establish actual
PostgreSQL backend-to-OS PID linkage and retain PID-reuse limitations.

Count two worker and two observer opening attempts at most, one active throughout
both sequential peers. Reserve each slot before any dial; failed attempts consume
it and cannot be replaced. Count denied cancel hooks and admin setup/fault lanes
separately and stop admin lanes before collection. Failed-peer observation is
allowed only by the admitted owner contract: validated PID, joined client, live
original bound; it cannot restore success. Otherwise tear down the fixture.

## Supervisor, receipt release and implementation batch

Register strong root and host leases before any resource acquisition. Discarded
Session/Owner copies, GC and channel/process failure cannot remove obligations.
The outer fixture persists across both peers; releasing one completed peer slot
never releases guest/cluster/key custody. No next peer until worker, observer and
helper cleanup for the preceding slot is independently confirmed.

The separate host supervisor starts the admitted absolute 30-second wall before
launch. A terminal failure or wall expiration cancels collection and terminates
only owned live process handles, then shuts down the owned disposable VM. It can
report fixed failure while peer Finish is held. Kill, elapsed time, guest death or
late nil results cannot establish Wait, descendant, host transport/callback or
key/socket joins. Unconfirmed obligations remain strongly held. After confirmed
VM/transport/process/socket/key teardown, release only those proven obligations
and retain failed status forever. Publish native receipts only after both valid
peer artifacts and complete final teardown; failed runs publish failure evidence
only, never an admitted catalog slice.

After admission, aim for one coherent implementation batch: private Owner and
bridge state machine, fixed launch/source/credential binding, observer allowlist
and supervision composition, independent host faults and source/build/scan evidence.
Split only at an actual repository/risk/design blocker. Before native execution,
review the new binary hashes, exact ABI/FD budget profile and #76 upkeep; then
qualify two fresh installations with actual different role OIDs and complete
named fault/resource/teardown cases. No full PO/BK/RS/C/M, native startup/runtime,
operator/public/release gate closes from this proposal or its future host tests.
AWS comparison and dedicated AMD64 measured performance remain deferred. Add no
tracking runtime, paid automation, workflow, installed service or live change.

## Admitted installed custody and launch refinement

[Combined installed contract](catalog-installed-fixture-custody-v1.md) and
[LC01–LC12](catalog-installed-fixture-custody-test-design-v1.md), Core #249/#110,
admitted by [Core #250](https://github.com/gonz0w/aervium-core/pull/250), define
bounded bundle/seed/live-target expectations, fixed host/stdout shapes,
same-lease preparation and actual server/descriptor ownership before installed
tools. They admit a source-reviewed fixed base-env forced-command
prefix to supply the three-entry environment/Dir before controller Go startup;
the refinement replaces the earlier direct-path design, without supplying actual
binary/SSH entry measurements. [Byte comparisons](../../testing/M2-catalog-installed-bindings.md)
add no installed or native authority.
All new binary/ABI/installed/native authorities remain absent.
