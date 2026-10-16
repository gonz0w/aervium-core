# M2 catalog native packet source profile — v1

Status: record-semantics refinement proposed under Core #274, parent #110.
Original source implementation/profile admitted by maintainer merge of
[Core PR #248](https://github.com/gonz0w/aervium-core/pull/248), 2026-10-14,
canonical `d66d1f5d78be2981c4cdf340538dbe33a496ba09`, under
[Core #247](https://github.com/gonz0w/aervium-core/issues/247), parent
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: admitted [fixture control](catalog-role-fixture-control-v1.md),
[FC01–FC14](catalog-role-fixture-control-test-design-v1.md), PO/BK contracts and
approved PRD/EDD/TDD. Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002,
M2-BUDGET-001. [Component evidence](../../testing/M2-catalog-native-packets.md).
The original review recorded source-derived expectations only. Core #273 later
adds the exact partial observations linked below; its aggregate profile failed.
This proposed refinement supplies no passing replacement, installed executable
or collection-launch admission.

## Combined security boundary

The private Core packet component combines anonymous pair acquisition, bounded
ancillary parsing, exact detached identity comparison, per-direction transport
budgets, descriptor rejection cleanup, original deadline retention and joined
cancellation/close. It composes with the already admitted bridge grammar and
phase machine. No exported constructor, product command, installed helper or
operator route uses it. The supplied expected identity and nil local close result
cannot establish source custody, saved IDs, taint, parent/child linkage, a live
process route, worker/server absence or complete native Owner.Finish.

The security boundary is reviewed before the controller/Owner/observer binaries
and their native admission. New syscall/ancillary/descriptor custody is kept in
one PR with faults, integration, source review and checks. Later installed launch
must bind actual process profiles and inherited fd 3, root-owned executable
custody and target/SSH restrictions before using this component. This delivery
neither admits those binaries nor executes unreviewed native helpers.

## Fixed source-derived ABI and budgets

Expect little-endian FreeBSD/amd64 only. OpenBSD, FreeBSD/arm64 and host macOS do
not select the native implementation. All other platforms retain the portable
byte/test component without a native acquisition fallback.

| Boundary | Expected value / observable rule |
| --- | --- |
| Acquisition | AF_UNIX, SOCK_SEQPACKET, SOCK_CLOEXEC and SOCK_NONBLOCK in one socketpair call; no pathname/listener/search |
| Persistent credentials | level 0, LOCAL_CREDS_PERSISTENT 3; enable/read back 1 on each receiving endpoint |
| Ancillary header | 12-byte cmsghdr, eight-byte alignment, data starts at 16; uint32 length and int32 level/type |
| Credentials | SOL_SOCKET 65535, SCM_CREDS2 8, version 0; PID/real-effective UID/GID and count at offsets 4/8/12/16/20/24, groups start 28 |
| Complete groups | exactly 1–15 unique groups, primary GID included, IDs/PID <=int32 max; group order normalized only for exact set comparison; 16 rejected |
| Credential body | 32–88 bytes; exact 28+4×count, no trailing body |
| Cmsg credentials | CMSG_LEN 48–104; exactly one credential record; zero header/alignment padding in this proposed profile |
| Receive scratch | 1025 payload bytes, 512 ancillary bytes; accepted record 1–1024 bytes and MSG_EOR 8 only after normalizing the preserved requested CLOEXEC input bit |
| Short reads / truncation | The selected seqpacket path can retain a tail without MSG_TRUNC. Endpoint requires complete EOR within 1024 bytes and never reassembles. MSG_TRUNC 16 or MSG_CTRUNC 32 still rejects; ancillary truncation keeps uncertainty regardless of visible descriptor cleanup |
| Rights | SCM_RIGHTS 1 always rejects; bounded fixed table <=124 identifiable descriptor slots; mark/read back CLOEXEC, close each once even after earlier invalid record |
| Lifetime | <=eight packets and <=8192 bytes in each direction; independent counters, no reset at permit/query/half-close |
| Deadline | original monotonic context <=five seconds; earlier caller deadline retained after operation return; <=18 bounded tightening watches (eight sends + eight receives + two half-close observations) |
| Ancillary inheritance | recvmsg explicitly requests MSG_CMSG_CLOEXEC 262144 through poll-aware RawConn.Read; no post-receive-only fallback; require returned input bit on success, strip only that bit, reject other unknown flags |
| Send | one sendmsg with MSG_EOR per packet through RawConn.Write; partial progress terminal, no stream completion/split loop |
| Pair custody | record before acquisition, original FD numbers plus owned files, separately owned FileConn duplicates; <=two held pairs for the overlapping Owner/observer routes; this cap grants no retry/fixture authority |
| Close | stop/join original, shorter-bound and active operation watches, actual reader/writer/provider return and local close before release; unknown descriptor/close accounting remains strongly rooted |

A short final cmsg may omit final alignment padding only when its stated length
exactly equals the received tail. Incomplete headers/lengths/tails never become
invented FD integers. Continue parsing structurally identifiable later rights
records after unknown, bad-padding or credential failures. Duplicate/negative
FD values, partial rights integers, truncated control, impossible returned counts
or failed mark/close remain uncertain. No raw ancillary data, FD or peer inventory
appears in ordinary errors, formatting or published receipts.

The original empty-EOR/atomic-discard hypotheses failed their initial native
predicates in [Core #273's actual observation](../../testing/M2-native-packet-record-semantics.md).
No failed tuple was emitted; the aggregate measurement remains failed. The
replacement source-derived expectation is a zero-payload **control-only** message
without EOR, distinct from shutdown's zero payload/control/normalized flags.
Only zero payload/control/flags with nil/EOF is candidate EOF; control-only or
incomplete/oversized records remain terminal errors under unchanged endpoint
rules. New exact raw probes must measure both portions before qualification;
there is no fallback or endpoint fragment reassembly.

## Source review decisions

Re-read immutable FreeBSD releng/15.1 snapshot
`e38a7085f3a8ecd317c947591fe42b5ca9ab317b`; the first four files match the prior
[review receipt](../../testing/M2-catalog-role-fixture-control-review-2026-10-12.json):
[socket layout](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/sys/socket.h),
[local options](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/sys/un.h),
[kernel implementation](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/kern/uipc_usrreq.c)
and its Unix socket manual. Additional
[syscall source](https://github.com/freebsd/freebsd-src/blob/e38a7085f3a8ecd317c947591fe42b5ca9ab317b/sys/kern/uipc_syscalls.c)
shows requested recvmsg flags copied to msg_flags, preserved by soreceive and
copied back. Normalize only that input hint. Go's generated FreeBSD syscall may
return -1 on would-block; RawConn poll retries only with no positive payload or
ancillary progress. Independent tests cover both source-derived edge decisions.
Snapshot identity does not establish the guest's
patched ABI or actual cmsg padding, group ordering, descriptor/EOF behavior.

Verify the reviewed Go 1.27.2 Darwin/arm64 archive, source files and installed
compiler/gofmt byte-for-byte. The selected FreeBSD `ReadMsgUnix` path uses flags=0
and marks received descriptors after reception. Its source policy does not supply
atomic ancillary CLOEXEC. Use the owned UnixConn's poll-aware RawConn and the
kernel flag explicitly instead. RawConn preserves flags/counts without Go's
zero-read EOF conversion. `Conn.Write` loops for completion; direct single-record
sendmsg exposes partial progress rather than hiding a split packet.
These are inspected source decisions, not native syscall traces or FD leak proof.

## Custody and next admission

Pair acquisition keeps both originals available. A future controller can hand
the selected original to the exact child as fd 3, close its parent copy only after
recorded Start outcome, and separately wrap the retained parent endpoint. Sender
PID/profile binding happens after independent process capture. No pre-Start PID
assertion authenticates a route. Record an initiated duplicate before accepting
its returned handle; uncertain failed duplication keeps the pair rooted.

An endpoint joins cancellation callbacks and every active method before local
release. A forced raw close wakes I/O but does not substitute for its return.
Uncertain rights/provider close stays rooted through GC and forbids a success
claim. A local confirmed cleanup can release its own records while the attempt
remains failed; it cannot release a separate child/fixture obligation. Outer
fixture/controller leases must still own pending acquisition, Start, duplicates,
child endpoints, process/source/target custody and independent VM/SSH teardown.
There is no finalizer, replacement route, PID lookup or recursive observer here.

Before native entry, review exact controller/Owner/observer source/module/license/
binary receipts, saved-ID/group/taint and installed FD/ABI budget profile. Measure
persistent credentials in both directions, 15/16 groups, same-UID foreign fork,
parent death/reap, real group ordering, cmsg padding/alignment, empty/shutdown,
truncation, rights flooding/descriptor counts and concurrent exec inheritance.
Qualify original/duplicate fd 3 handling and no worker leak. Then compose actual
helper/observer/target and qualify two fresh installations plus full FC/PO/BK/RS/
C/M/resource/teardown. [Preparation evidence](../../testing/M2-catalog-builder-preparation.md)
is bounded upkeep only; broader #76 remains open. No product catalog/startup,
runtime/operator/public/browser/performance/release gate closes here.
AWS comparison and dedicated AMD64 measured performance remain deferred.

The proposed [installed custody and launch refinement](catalog-installed-fixture-custody-v1.md)
under Core #249 defines the next manifest/target/bootstrap/fd-3 boundary. It is
pending admission and does not add installed binary or measured ABI authority.

## Proposed record-semantics refinement

The [replacement review](../../testing/M2-native-packet-record-semantics.md),
Core #274, re-reads immutable FreeBSD snapshot
`893c7c99b60dd500a1ad30de667713e2400de15a`:
[seqpacket send/receive](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/uipc_usrreq.c)
shares the stream method and has no PR_ATOMIC flag. A short read leaves a data
tail and only the final mbuf supplies EOR; that path does not assign MSG_TRUNC.
[Data-chain construction](https://github.com/freebsd/freebsd-src/blob/893c7c99b60dd500a1ad30de667713e2400de15a/sys/kern/uipc_mbuf.c)
returns an empty chain for zero data/leading space, while persistent credentials
can still supply control. These explain independent failure conditions in the
old predicates, not their unreported actual tuples. Complete-record, identity,
size and terminal cleanup rules remain unchanged in production. Exact replacement
source/build/binary/plan review precedes fresh measurement; the four earlier
quiet subtest passes do not close the aggregate or installed/catalog gates.

## Measurement cleanup-scope candidate

Core #278's exact #275 candidate reached all six case bodies after fresh clean
p5 preparation, but TRUNCATION/EMPTY_EOF failed a deferred whole-registry check
while another pair awaited LIFO cleanup. The aggregate remains failed; no full
native admission follows from body predicates alone. Core #279 refines only the
harness: verify each pair's known-descriptor closure and own registry absence,
then require global registry emptiness after all case cleanups, including Fatal
paths. Production pair/endpoint/transport code, tuple/identity/flags/EOF rules and
original bounds do not change. Exact replacement source/build/binary/plan review
precedes any changed guest execution; native regression remains pending.
