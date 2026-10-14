# M2 protected-role fixture control — Test Design v1

Status: Admitted with [fixture-control design](catalog-role-fixture-control-v1.md)
by maintainer merge of [Core PR #240](https://github.com/gonz0w/aervium-core/pull/240),
revision `f099fb17fc8593c31f31e52a6e381c5e0ab5d7cb`, under Core #239, parent #110.
Requirements: M2-STATE-002, M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001.
Authority: approved [TDD](TDD.md), admitted [PO design](catalog-role-process-owner-test-design-v1.md),
[BK design](catalog-role-backend-test-design-v1.md) and
[RS design](catalog-role-slice-test-design-v1.md).
Complete FC01–FC14 below remain planned. The [host integration evidence](../../testing/M2-catalog-role-fixture-integration.md),
Core #241, records selected synthetic/host subsets, including the actual observer
driver against a fake server. Source review and host subsets are not native execution.

## Independent evidence lanes

Host tests use independent packet/frame producers, real subprocesses and explicit
Start/Wait/read/write/close/watch barriers. Inspect actual retained ownership,
accepted byte/frame counts, database opening attempts and final process/descriptor
joins. A synthetic credentials/provider result tests scheduling only; it cannot
qualify FreeBSD SCM_CREDS2, setgroups, peer authentication or server disappearance.
Encode hostile bytes independently of the production serializer. Exact/one-over
arithmetic that requires synthetic state must be labeled as such.

Native entry requires reviewed new installed binary/ABI/budget authority and #76
upkeep. Run only fresh disposable FreeBSD/amd64 PostgreSQL 18.6 fixtures, both real
peers, two installations with different actual role OIDs. Bind signed candidate,
all tool/source/module/query/binary/kernel/package/profile hashes and actual
syscall/FD/server/VM observations. Preserve failed and skipped candidates. Receipts
keep private PID/key/error/setting metadata out of published evidence and retain
per-case lane, actual result, counters and teardown proof. No planned row becomes
passed because documentation checks or its synthetic analogue pass.

| Case | Observable acceptance | Required lanes and existing mapping |
| --- | --- | --- |
| FC01 — source and launch | Wrong path/digest/size/inode/edge/ACL/mode/link count/identity/saved IDs/taint/groups rejects; partial acquisitions remain recorded. Exact argv/env/Dir and controller-only setgroups/setgid/setuid; worker receives no override or fd 3. No ambient SSH/config/key or mutable host-key admission. | Host construction/source barriers; native source/kernel/exec/FD/SSH inventory. PO01/02/12, BK01/10. |
| FC02 — real message credentials | Each direction has persistent SCM_CREDS2 on every packet; wrong real/effective IDs, PID, group list, version/length rejects. Same-UID fork/foreign pair and parent death/reap cannot authenticate; 15-group exact inventory qualifies, 16 or truncated inventory rejects. | Host independent malformed ancillary seam; native kernel/ABI/parent/group/fork tests mandatory. PO01/12, BK01/10. |
| FC03 — bounded packet/ancillary input | Exact/one-over 1024 payload, eight packets, 8192 lifetime bytes and 512 ancillary scratch; malformed canonical/depth/node/container/string/key/seq input, truncation and zero packet fail. Clean shutdown differs from empty packet. SCM_RIGHTS descriptors closed/recorded, uncertain accounting retains fixture until teardown; no leak during concurrent exec. | Host independent producer and bounded allocation counters; native seqpacket flags, CLOEXEC/rights flood/FD counts. PO02/05/07, BK03/05/09. |
| FC04 — route and phase | Replay, wrong fixture/attempt/peer/target, extra permit or ack, unknown commands, opened after command, mismatched ready/joined PID, premature joined/observed/EOF fail. Trusted compiled sender and source required even for valid JSON. | Host controlled two-route replay, independent worker/bridge encoders; native source/kernel route substitution. PO03/04/12, BK05/10. |
| FC05 — original deadline propagation | Delay/cancel each source/Start/packet/permit/query/C/Wait/observer stage. Root monotonic <=five seconds; each earlier Query deadline acknowledged before command, later deadline never extends. Clock disagreement tightens/rejects, no timer renewal or observer after shortened expiry; observed/cancellation race cannot publish artifact. | Host deterministic barriers, real timers and independent clock metadata; native stalls and remaining timeout trace. PO08, BK06/09. |
| FC06 — complete Owner Finish | All worker joins and source checks precede joined; full bridge EOF/I/O/watch/original+duplicate descriptor joins precede Finish nil. PID/graceful metadata alone cannot satisfy it. Helper candidate/zero Wait/EOF and final controller checks needed too. Reorder/hold/fail each obligation and preserve sticky error. | Host real child/pipe/socket and join barriers; native full launch and endpoint inventory. PO03/06/08, BK08. |
| FC07 — retained copies and descendants | Drop Session/Owner/controller references and force GC while Start/read/write/Wait/close/observer blocked; one strong registry and slot remain. Copied Finish/Close joins once. Inherited pipe/bridge holders cannot release after parent Wait or forced closure; signal only held live handles. | Host controlled actual descendants and separate test cleanup; native foreign holder/guest teardown. PO07/09, BK08/10; C13 remains separate. |
| FC08 — observer driver bytes | One fixed pid-slot query, exact setup/timeouts, one bool false, correct metadata/Ready/rollback/close/CleanupDone. Independent missing/extra/NULL/type/field/trailing/notice/flood/error/close faults reject before unbounded driver decode. Derived observer budget table exact/one-over tests required before native entry. | Host independent PostgreSQL encoder and real admitted driver; native query/transaction/socket measurements. PO11, BK03/04/06/08. |
| FC09 — process and server absence | Observer stdout exact ready/absent/closed, clean pipes/zero stderr/zero Wait, source/kernel/bridge joins; root verifies actual observer OS backend PID. Worker still present returns true/failure. Observer alive/reused/inaccessible/unknown/ambiguous OS result fails; only ESRCH, no signal/retry/recursive observer. | Host fixed-error/scheduling subset; native real server/OS PID linkage, existence/reuse and syscall trace. PO11, BK08/10. |
| FC10 — opening attempts | Both workers and observers <=four attempts/connections, <=one active; failed opening consumes slot. No observer until joined+EOF, no next peer until helper/observer cleanup. Denied cancel hooks counted separately, admin/fault lanes stopped and independently inventoried. | Host independent dial counters and held joins; native socket/server/admin accounting. PO11, BK01/07/08. |
| FC11 — independent supervisor | Hold Finish past attempt/wall limits; host reports terminal failure and owned teardown independently. Delay Kill, VM Wait, host transport/callback/FD/key cleanup; custody remains held. Guest death cannot join host callbacks or restore a failed artifact; wall starts before launch, not failure. | Host owned subprocess/supervisor barriers; native actual VM/SSH/process/socket/key teardown. PO10, BK09/10. |
| FC12 — complete both-peer artifacts | Real Collect/Session/Owner/bridge/controller exchange yields exact admitted golden role slices only after every normal join; no partial role artifact or receipt before final fixture teardown. Failure in second peer invalidates whole fixture receipt; first peer slot is not final release. | Host independent frame driver and synthetic credentials clearly labeled; native both identities/snapshot/defaults/artifacts and final teardown. PO03/11/12, BK02/04/08/10, RS01/06/09. |
| FC13 — provenance and redaction | Reject substituted source/module/license/binary/ABI/target expectations; retain original worker/source/query hashes and native-null inventory until qualification. Private PID, key, password, setting and error canaries absent from public outputs/receipts. Two installations have distinct actual OIDs, no fabricated values. | Host binding/redaction and candidate scans; native installation/profile/OID source and teardown. PO12, BK10. |
| FC14 — failure recovery | Every partial Start/dial/channel/close/observer/teardown failure is terminal, no retry, replaced observer, finalizer, duplicate release or late nil revival. Independently confirmed never-started cleanup is distinguished from uncertain initiated Start. Restoring source or baseline cannot resurrect attempt. | Host deterministic acquisition/failure matrix; native startup/fault/retained teardown. PO02/06/09/10, BK06/07/08/10. |

## Private native packet component subsets

[Core #247 packet evidence](../../testing/M2-catalog-native-packets.md) records
selected FC01/02/03/05/06/07/13/14 byte/host subsets, actual host descriptor closure,
synthetic complete bridge exchange and FreeBSD-only cross/static checks under the
[source-derived packet profile](catalog-native-packet-profile-v1.md). It adds no
native syscall/credentials/FD/EOF, installed executable or full-case result;
complete FC01–FC14 remain planned. Earlier failures/evidence stay intact.

## Admission and closure

Core #239 was a combined design gate only. Required foundation/source consistency
checks and maintainer merge admitted the design, not these complete cases. Implement the
related Owner/bridge/observer/supervisor with focused iteration checks and final
required candidate verification in one coherent batch where feasible. Native
execution still waits for exact new binary/ABI/observer budgets and reviewed upkeep.
FC mappings refine, never replace, full PO01–PO12/BK01–BK10/RS01–RS09/C01–C14/M01–M16,
native resource/startup/runtime/public/operator/release acceptance. AWS comparison
and dedicated AMD64 measured performance stay deferred.
