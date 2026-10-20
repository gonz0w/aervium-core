# M2 operator protocol Test Design v1

Status: design amendment proposal, 2026-10-20. Authority:
[operator contract](operator-contract-v1.md), [M2 TDD](TDD.md),
M2-BOOT-001/002, M2-OPS-001/002, M2-OWN-001/002, M2-CRASH-001/002,
M2-KEY-002/003 and M2-UPGRADE-002. Refs Core #111/#113/#110.
OP-P covers the bounded byte/model batch only; actual phase ownership, ordered
COMMIT/Seal and cleanup/output barriers belong to OP-N and later integration tests.
These are required families, not a claim that implementation or native tests ran.

The private portable batch must test the whole request/config/profile/result and
bounded detached-state classification outcome, not a supplied `safe` boolean. Use public
literal test patterns and independently recorded phase barriers. It must open no
operator paths, generate no real credentials, connect no SQL and start no listener.
Actual installed authority stays unimplemented and cannot be constructed from
an exported interface, decoded receipt or copied success value.

| Portable family | Required independent observations |
| --- | --- |
| OP-P01 request/config | Exact three arguments and each selected action; unknown/reordered/abbreviated/duplicate/equals-form/extra arguments reject. Existing strict config parser, complete ASCII path boundaries, exact control-file equality and every case-sensitive PG environment name reject before provider entry; errors redact supplied sentinels. |
| OP-P02 one-time profile | Independent literal canonical ten-member document plus LF, exact fixed region/loopback distinct ports/environment/account, uppercase-base32 AKIA and 30-byte base64 secret, canonical public-CA base64 and 16-KiB cap. No alternate endpoint, session/private key, unknown/duplicate/member/type/version or implicit M1 format. Shape validation is distinct from actual CA/registry/secret binding. |
| OP-P03 result/error | Exact literal provision/status/start action/state pairs, format/version/order/LF/4-KiB cap; profile path only for provision and exactly derived. Zero/invalid/cross-action pairs reject; byte encoding proves no actual completion. Fixed exit2 categories, sticky exit3 recovery; no raw error/SQL/config/secret sentinels or success bytes on failure. |
| OP-P04 detached state | Independent literal snapshots: installed-empty, key-only, complete registered-only, incomplete/mismatched, fully committed and unknown/delivery-failed. Missing installation/catalog, invalid configured/account/environment/key context and out-of-bound counts never become fresh/complete. Classification supplies metadata only and calls no operation. |
| OP-P05 retained failure | Registration-only, failed/unknown COMMIT, partial profile, invalid key/counter/history and failed cleanup classify recovery-required, never permission to resume/reset/reissue. Apparent later success cannot clear explicit retained unknown/effect failure. |
| OP-P06 bounded input | Count/size/context/enum boundaries, zero/nil malformed snapshots and copied values are deterministic/refused without allocation from supplied counts. Pure classification creates no owner, worker, lease, clock sample or effect. |
| OP-P07 redaction/preservation | Formatting parsed requests, profiles and snapshots redacts private fields; raw errors/config/key/secret sentinels are absent from diagnostics. Encoding returns bytes only and writes no sink or file. Native consumer must perform cleanup before invoking a real writer. |
| OP-P08 compatibility/preservation | Existing M1 CLI/bundle and runtime grants/compiled install SQL/source-inventory unchanged. No root provision registration, real custody/SQL/crypto adapter or production credential generation. Unknown/newer/mixed schema/state and incomplete staged anchor refuse; missing/deleted live bootstrap never silently recreates authority. |

| Native/integration family, later on the admitted disposable FreeBSD durable target | Required actual evidence |
| --- | --- |
| OP-N01 fixed identities | Exact untainted original UID/GID-zero installer entry, unchanged canonical groups, effective literal root-to-existing-postgres map and administrator/owner/peer observations; missing/mismatched identity and UID/GID handoff/role override refuse. Non-root start/status owner and migrator secret exclusion remain unchanged. |
| OP-N02 original custody | Actual no-follow retained config/parents/targets, FS/ACL/UID/GID/links/aliases/storage/peer guards; independent original socket/live process/start/cluster and full auth-source digests/effective order; SQL/cached PID alone cannot substitute. Original nonblocking environment/session locks/four-connection budget; unknown catalog baseline refuses. |
| OP-N03 key/registration | Exclusive writer-private key creation and write/file+parent fsync/close/revalidation cuts; actual anchor/lifetime/ledger/watermark registration, immediate FK and separate positive COMMIT visibility, no active state. Retained staged or unknown state is not resumable fresh provision. |
| OP-N04 transaction/crypto | Actual outer account lock/current UTC and independent confirmed reservations, all typed envelope purposes/registry/FK/audit/export/endpoint completeness, exact positive/unknown COMMIT and crash cuts; final state atomic, bookkeeping retained. |
| OP-N05 profile/output | Exact real CA/config/account/secret bindings; exclusive protected profile, every file/parent sync/close and partial output cut, no profile before confirmed state and no redisclosure/rebootstrap. Independent on-disk/DB observation plus redaction and client interoperability. |
| OP-N06 start/status | Existing complete state and clock/TLS/ownership gates before listener, no reset/import/renewal; active/busy/partial/unknown/refused native states. Read-only status changes no watermark or state. Authorized deletion of original bootstrap live row preserves immutable binding and grants nothing to same-name recreation. |
| OP-N07 cancellation/cleanup | Real original child/pipe/SQL/listener/private-operation joins, noninterruptible/uncertain cuts, DB release before environment lock, five-second attempts and original 60-second provision/start budgets; failed attempts remain recorded. |
| OP-N08 preservation/recovery | Exact FreeBSD durable OS/release/source/tool/artifact profile and separately preserved OpenBSD developer compatibility; original retained history, rejected older binary/unknown formats, bounded RSS/disk/fixture quotas, independent teardown. Explicit undelivered-key revocation/replacement and backup/restore remain separate admitted workflows, never automatic recovery. |

Portable providers are deliberately synthetic protocol tests, never installation,
peer/catalog/native receipt substitutes. Source/cross-build/CI results do not pass
OP-N or close #110/#112/#113/#105, M1, client/browser/resource or release gates.
Pin any later native packet/candidate separately; this design starts none.

## Approved fixed installer binding comparison batch

The [binding amendment](installer-binding-v1.md) fixes root-to-existing-postgres
selection, quoted literal HBA database/map expectations and separate native/SQL
observations. [Focused source tests](../../testing/M2-installer-binding.md) cover
fixed derivation, nil/foreign/copied values, inherited routing, both root capture
cuts, missing/mismatched admin/source/target/process/cluster observations, PID
reuse, auth-source/order drift and redaction. No metadata comparison returns an
installed owner or native/cleanup proof. Actual OP-N01/02/07 and remaining original
action/SQL/profile/runtime acceptance are still required.
