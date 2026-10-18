# M2 installed catalog fixture custody — Test Design v1

Status: Admitted with [custody/launch contract](catalog-installed-fixture-custody-v1.md)
by maintainer merge of [Core #250](https://github.com/gonz0w/aervium-core/pull/250)
under [Core #249](https://github.com/gonz0w/aervium-core/issues/249), parent #110.
M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001. Refines admitted
FC01–FC14, PO01–PO12 and BK01–BK10 without replacing their complete cases.
All native rows below remain planned. [Byte comparison evidence](../../testing/M2-catalog-installed-bindings.md)
under Core #251 covers only the explicitly mapped portable subsets. Historical source/shape review supplies
no installation, process/credential/FD/VM, SQL or native outcome.

## Independent lanes

Use independent canonical producers, descriptor/kernel/process observations and
explicit acquisition/read/Start/Wait/write/close/watch barriers. Synthetic SHA,
UID/GID/PID/dev/inode/lease values are test data, never native authority. Exact
byte/structure arithmetic at a cap unreachable by accepted semantic objects must
be labeled synthetic; do not pad a valid object into another valid object.
Do not use production parsers/serializers as the sole expected oracle.

First measurement execution requires the contract's separately reviewed exact
binary/source/profile/measurement plan, including its test harness. Collection
entry additionally requires matching primitive measurements and actual installed
entry guards; source/cross evidence alone is insufficient. Both require
same-guest upheld preparation, never a stopped receipt. Bind signed candidate,
source/module/archive/license/compiler/query/binary/package/kernel/SSH/env/profile
hashes and actual measured groups/FD/argv/Dir/EOF/Wait/server/VM observations.
Run only fresh disposable FreeBSD/amd64/PostgreSQL 18.6; two installations must
show different actual OIDs. Keep original failed/skipped/nonqualifying sources,
private recovery custody, redacted receipts and per-case native lane/result.

| Case | Observable acceptance | Required lanes / existing mapping |
| --- | --- | --- |
| LC01 — grammar and file custody | Exact key/types and canonical bytes; 16-KiB bundle/seed, 8-KiB target and structural exact/one-over limits. Missing/null/unknown/duplicate keys, escaping/trailing/invalid integers reject before variable allocation. Wrong UID/GID/mode/links/ACL/flags, unsafe ancestors, symlink/alias/device/inode/content substitution at each guard reject permanently. | Independent byte/vector/portable custody barriers; native actual FS/ACL/FD/size/continuity. FC01/03/13, PO01/12, BK10. |
| LC02 — independent bundle expectations | Every new tool/source/module/notice/ABI/budget digest has external reviewed authority; own/sibling installed hashing cannot set it. Missing/unbound/null/template values prevent entry. Reject wrong frozen worker size/hash, substitute build receipt/toolchain/graph and self/cyclic hash dependencies. | Source/build proof and hostile expectation bytes; native actual installed source/metadata/library revalidation. FC01/13, PO01/12. |
| LC03 — seed and registry policy | Fixed DB/socket/port/PGDATA/source paths, exact OS/account/effective group profile and HBA/ident/static state. Reject aliases/extra groups/stale setup/wrong peer. pwd.db metadata-only: no read/hash/copy; master.passwd/spwd.db never opened, including root controller or indirect root getent/libc lookup. Directory identity/security metadata stay held through legitimate PGDATA size/link changes; directory bytes/links/digest fields reject. Wrong kernel saved IDs/taint/libc observations reject. | Host independent inventories/read-attempt counters; native kernel/libc/FS/HBA/syscall trace. FC01/02/13, BK01/02/10. |
| LC04 — same-lease preparation and key transition | Stopped or foreign preparation receipt/VM alias cannot hand off. Delayed preparation/admin/key revocation/join remains strongly held. Old setup key, alternate auth, absent forced command, PTY/agent/forwarding/user-rc/environment injection reject before controller entry; base env/shell/sshd hash/custody substituted rejects. | Host independent owned-child/key/transport barriers; native actual private SSH restrictions, exact env/argv/Dir/FD and before-exec chain. FC01/07/11/13, BU01/02/08/09. |
| LC05 — host admission and time | One <=512-byte frame and clean EOF, six keys, fresh same fixture and externally pinned manifest/seed. Extra/partial/late/oversized/foreign frames, uncertain stdin, clock disagreement or canceled context fail. Host <=30 s before launch; root <=30 s before read; startup <=1 s; each peer <=5 s before acquisition. Earlier bounds never renew at handoff/permit/observer/teardown. | Independent frames/clock metadata and real timers/blocked methods; native pipe/SSH/deadline/remaining-budget observations. FC03/04/05/11, PO08/10. |
| LC06 — owned server and live target | Start only fixed foreground postgres against admitted preexisting PGDATA with exact groups/env/argv/Dir. No initdb/DDL, PID-file/FindProcess authority, daemonization or alternate path. Complete source/socket/Start/Wait records precede target seal and helper; wrong live PID/socket inode/metadata/bytes/seed/manifest/custody binding reject. <=128-KiB combined private server diagnostics; one-over/uncertain pipe close holds failure. | Host actual process/pipe/Start/record/seal barriers with synthetic kernel/PGData; native server linkage/FD/syscalls and held live source/socket. FC01/03/07/10/11/13, PO02/07/10/12, BK10. |
| LC07 — fd-3 acquisition and transfer | Record both originals before launch, exact CLOEXEC/nonblocking/persistent-credentials readback, one child fd 3 only. Delayed/failed/uncertain Start and every original/duplicate close preserve custody. Child marks original CLOEXEC before worker Start; runtime descriptors classified separately. No source/manifest/seed/target/key/lock/parent endpoint leaks to children. | Independent host barriers and actual file-pipe/exec inventories; native SCM_CREDS2/rights/FD-flood/concurrent exec/Start inventory. FC01/02/03/06/07/14, PO02/05/07. |
| LC08 — parent/target authority | Valid file hash or packet JSON alone cannot admit. Fresh inherited endpoint + kernel-captured live parent + trusted controller source/profile + root admit bind all identifiers/peer/target/deadline. Same-UID fork, foreign pair, wrong parent, reap/route death, stale target, message-PID lookup/reconstructed route reject. Owner does not derive root's expected target from its own report. | Independent foreign/stale byte/source/route producers; native actual fork/parent/credentials/source/EOF. FC02/04/13, PO01/12. |
| LC09 — complete helper/observer predicate | Keep existing seven-packet Owner and one-shot observer rules/budgets. Joined requires actual worker C/EOF/zero Wait/pipes/watches/source/kernel joins; observed requires exact false SQL/driver close, observer output/Wait/bridge/OS-ESRCH. Extra opening/failed retry/no-PID/early observer/next-peer/missing or late joins fail; no signal of parsed PID. | Existing host composition plus held source/process/packet barriers; native full driver/kernel/server/process/fd3/accounting/absence. FC05/06/08/09/10/12/14, PO03/06/08/11, BK03/04/06/07/08. |
| LC10 — provisional candidates | Two <=2048-byte frames/<=4096 lifetime, exact wrapper/peer order/digest, unchanged original slice caps/golden. Overflow/missing/extra/unknown frames, wrong slice hash/schema or first candidate followed by second failure never publish receipt. Zero stderr, real complete stdout EOF and zero root Wait required. | Independent nested canonical frames and real stdout/Wait barriers; native both-peer artifacts/source/teardown. FC03/06/12/13, RS01/06/09, PO12. |
| LC11 — independent terminal teardown | Hold server/helper/observer/packet/source/reader/close/Wait callbacks through cancel, deadline, copies and GC. Host marks failure/owned VM teardown independently; guest death/forced close/elapsed time/late nil cannot join host callbacks or restore receipt. Signal only held live handles; postmaster Wait cannot prove all descendants absent. | Actual host child/VM-like/transport callbacks and barrier registry counts; native held postmaster/descendants/VM/SSH/key/FD/source teardown. FC07/11/14, PO07/09/10/11. |
| LC12 — provenance, recovery and closure | Match final signed sources/builds/installed profiles and same-instance exact scope; private key/PID/group/path/error/password canaries absent from public receipts. Unconfirmed close retains recovery evidence. Recheck immutable image after teardown; no partial resume/overwrite or cross-instance reuse. Two real installs/different OIDs and full named native lanes required before catalog claims. | Source/check/redaction/synthetic vectors; native exact provenance and final join matrix. FC13/14, PO12, BK10, full RS/C/M/resource gates. |

## Admission and delivery

Close #249 only after required foundation/source/shape checks and maintainer
admission. The combined design introduces qualification-only manifest/seed/live
comparison formats and host/candidate protocols; it does not implement them or
replace native binary/profile review. Existing code/evidence remain frozen.
The design is admitted. Deliver related implementation/integration work together;
Core #251 groups all byte formats and streams at the security comparison boundary.
Privileged installed source/kernel/FD/target sealing/process/driver/supervisor
composition remains independently risky subsequent implementation and qualification.
Do not launch a new helper to bootstrap its own binary/profile authority.
Full LC/FC/PO/BK/RS/C/M, native resource, schema/runtime/startup/operator/public/
browser/performance/release stay open; AWS and AMD64 performance remain deferred.

The [source/seal subset](../../testing/M2-catalog-installed-sources.md), Core #253,
adds sixteen-source/root/public inventory faults, pending methods, copies/GC/close
uncertainty and no-retry seal cases. Host providers are synthetic; native shape
tests are cross-compiled only. Actual descriptor/ACL/edge/write/fsync/freeze/close/
recovery/credential/timing cases stay planned. No complete LC row is qualified
by these component checks.

[Root process subsets](../../testing/M2-catalog-root-processes.md), Core #255, map portable LC05/07/09–12 with actual host exec/pipe/Wait/FIFO-fd transfer and synthetic source/kernel/packet-route barriers. Pending methods, missing EOF/Wait, inherited writers, command mutation and close uncertainty retain failure. Native helper construction and single-attempt original-close are cross-reviewed only; complete native source/saved-ID/taint/SCM/FD/entry/process and full gates stay planned.

[Core #257 packet/worker subset](../../testing/M2-catalog-packet-dialogues.md) adds portable independent two-sided phase/transport faults, actual host worker acknowledgement/Wait/EOF and retained callback/deadline/copy cases, plus distinct observer admission vectors. Credentials/source/observer callbacks are synthetic; full native LC/FC/PO/BK and installed/controller/fixture predicates remain planned.

[Core #259 controller subsets](../../testing/M2-catalog-controller.md) cover real host child/worker/Wait plus synthetic source/kernel/packet/target/OS orchestration across both peers, reserved openings, helper joins before next peer and server/namespace terminal callbacks. Exact native installed entry, actual dial/socket/accounting, descendant and same-VM/SSH/key teardown remain planned; no complete LC row closes.

[Core #261 plan/candidate](../../testing/M2-native-packet-measurement-candidate.md) proposes only root single-process packet ABI/limits/truncation/empty/identifiable-rights/cancel observations with exact manual dispatch and teardown. Native rows remain planned until actual reviewed execution; group 15/16, child/parent/FD3/fork/concurrent-exec/full fixture acceptance are not filled by this scope.

[Core #294 descriptor/exec candidate](../../testing/M2-native-fd-measurement.md)
adds a bounded self-table primitive, actual host subprocess fault joins and exact
root FD3/stdio/worker-like/concurrent/negative measurement source/build/host plan.
[FD01–FD13](catalog-fd-measurement-test-design-v1.md) separate portable/host/cross
evidence from unexecuted native cases. No complete LC row, installed FD/entry/SSH
trace or broader native/runtime gate closes from this candidate review.

[Core #296 actual FD attempt](../../testing/M2-native-fd-observation-2026-10-18.md)
records SELF_TABLE PASS, STDIO_EXEC FAIL with unknown child predicate and
FD3_ADOPT/WORKER_NO_LEAK/CONCURRENT_EXEC/EXTRA_REJECT NOT_RUN. Actual outer VM/SSH/
key/I/O/Wait and unchanged-input checks PASS; no full FD/LC lane is inferred.
[Core #297 replacement](../../testing/M2-native-fd-diagnostic-candidate-2026-10-18.md)
adds fixed redacted child failure classes and a separately reproduced exact
candidate for review. All replacement native cases remain NOT_RUN; acceptance
predicates, budgets, frozen worker and full installed/native gates remain unchanged.

[Core #299 diagnostic attempt](../../testing/M2-native-fd-diagnostic-observation-2026-10-18.md)
records SELF_TABLE PASS, STDIO_EXEC CHILD_LAYOUT_PSEUDO and four later NOT_RUN,
with independent actual outer cleanup and unchanged inputs PASS. The fixed class
does not identify a raw pseudo row/path, prison status or pipe-access value.
[Core #300 source-backed profile correction](../../testing/M2-native-fd-profile-candidate-2026-10-18.md)
requires the exact four chroot pseudo rows with separate actual non-jailed kernel
guards, strict duplex anonymous-pipe access and independent F_GETFL checks.
Host faults/source/build evidence supply no measured new predicate; all corrected
candidate native cases remain NOT_RUN until exact maintainer review/merge.
