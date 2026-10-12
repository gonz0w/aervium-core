# M2 endpoint trust/cursor schema — planned native/public Test Design

Status: Proposed, 2026-10-12, with [the candidate](endpoint-trust-schema-v1.md).
Review: [Core #211](https://github.com/gonz0w/aervium-core/issues/211).
Parent: [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: approved [TDD](TDD.md), admitted [payload](secret-payload-format-v1.md),
[time T01–T16](time-state-test-design-v1.md),
[identity I01–I16](identity-state-schema-test-design-v1.md),
[bookkeeping B01–B14](bookkeeping-schema-test-design-v1.md),
[reservation R01–R20](reservation-test-design-v1.md) and
[audit A01–A16](audit-export-schema-test-design-v1.md).
These are planned cases, not executed TLS/SQL/driver/operator/public evidence.

After complete applicable admission, use isolated synthetic native PostgreSQL/
BSD fixtures and the exact reviewed driver/DDL/catalog/grants/private signer.
Record source/toolchain/native package and OS patch provenance, effective flush
settings, peer/descriptor ownership, named inventory, budgets and confirmed cleanup.
Core owns private certificate/crypto/SQL/lifetime/operator fault evidence;
Conformance independently uses public IAM/STS and reviewed client CA profiles,
without Core internals, database access or raw private audit. Do not capture keys,
secret DER, raw markers or credential-bearing SQL/HTTP/parser errors in receipts.
No AWS or measured AMD64 setup/execution; retain failed/skipped attempts separately.

| Case | Observable acceptance and requirement links |
| --- | --- |
| E01 — exact catalog/grants | Inspect all four tables, immediate FKs/uniques/checks/owners/default ACLs/peer mapping and complete manifest. Reject absent/extra/unknown state without repair. Runtime SELECT only; bookkeeping executor denied. M2-UPGRADE-002/PAYLOAD-002 |
| E02 — history/identity | Reject zero/short/long IDs, unknown purpose, duplicate slots/IDs, endpoint/credential cross-secret-ID reuse and orphan context. Fill 4,096 combined endpoint lifetimes and reject next before Seal/delivery; committed history survives retirement/restore. Cross-registry uniqueness needs locked admission, not local UNIQUE alone. M2-STATE-002/KEY-001/BUDGET-001 |
| E03 — staged switch | Exact three committed secrets; exercise two slots/purpose only inside offline atomic transition. Insert CA before leaf, stage before active switch, remove retired ciphertext after switch. Reject committed staging/extra/missing certificates/secrets; rollback old complete set, no mixed serving. M2-BOOT-001/STATE-002 |
| E04 — DER/profile | Bound 8,192 bytes, single DER/Raw equality, original digest/serial/time metadata, P-256/ECDSA-SHA256, exact raw DN/extensions/usages/constraints/SAN and explicit RFC-7093 SHA-256 SKI/AKI (including environment-override rejection). Reject PEM/trailing/multiple/unknown/duplicate/noncanonical or substituted rows, signed/zero/oversized serials. M2-PAYLOAD-002/KEY-001 |
| E05 — chain/key binding | Authenticate expected context/purpose before typed decode, match both private/public points, require distinct CA/leaf, explicit CA self-signature (not just trust-pool membership), constrained CA and leaf under active issuer. Wrong root/issuer/key, valid tag on wrong row, unknown payload/cert version or alternate curve fails with no partial key. M2-PAYLOAD-001/002/KEY-001 |
| E06 — duration arithmetic | Exactly 31,536,000 CA / 2,592,000 leaf seconds, issued full nanoseconds retained, NotBefore at issued whole second, zero subsecond DER fields, checked year-9999 overflow. Full leaf interval fits CA; no backdating, clipping, startup lifetime reset or developer 24-hour copy. M2-TIME-001/STATE-002 |
| E07 — expiry boundary | Before NotBefore, exact NotBefore, one nanosecond before NotAfter, exact NotAfter and after for both CA/leaf. Explicit local half-open admission rejects equality even though RFC/Go general verification is inclusive. Keepalive/public requests and later handshakes cannot continue protected use after observed expiry. M2-TIME-001/OPS-001 |
| E08 — live clock/custody | Inject wall regression/forward expiration and ownership/key/config loss at startup, private handshake signing/MAC/delivery barriers. No cache/detached callback/metadata revives authority. Confirmed independent watermark and retained-worker cleanup remain required. M2-TIME-001/PAYLOAD-002/OPS-002 |
| E09 — loopback clients | Native certificate hostname validation for localhost/127.0.0.1/::1; public client calls use admitted IPv4 127.0.0.1 listeners (localhost may use controlled IPv4 resolution), with selected private root, wrong name/non-loopback/old/system/untrusted root rejection. Minimum TLS 1.2 stays compatible; no client-cert bypass. Record Go plus independent reviewed SDK/CLI evidence on native candidate. M2-COMPAT-001/PAYLOAD-002 |
| E10 — no resumption shortcut | Tickets/resumption disabled in durable profile; attempt cached prior-session handshake at expiry, after restart/restore and private owner loss. Full current handshake gates still apply. M1 developer configuration/evidence remains unchanged. M2-STATE-002/TIME-001/RESTORE-002 |
| E11 — restart stability | Stop/start with valid exact state: unchanged CA/leaf DER/IDs/key meaning, HMAC key/markers and expiry. Wrong/missing/expired key or certificate refuses listeners/readiness with fixed private remedy; no import, regeneration or profile overwrite. M2-STATE-002/OPS-001 |
| E12 — marker semantics | Existing account/action/immutable-target/filter HMAC binding and marker format survive normal restart/current state pagination; wrong binding/tamper/recreated target or current authorization denial fails. No TTL/snapshot/MaxItems/format relaxation or old-key fallback. M2-STATE-002/COMPAT-001 |
| E13 — restore trust reset | Authenticated isolated restore preserves history but commits fresh CA/leaf/HMAC and EDD credential/session invalidation together. Old CA-only trust/marker/key/session/resumption fails before listeners; fresh reviewed profile/new bootstrap works. Old target remains untouched on failed transform. M2-RESTORE-002/CRASH-002 |
| E14 — rotation stability | Re-encrypt all three endpoint purposes using confirmed fresh-key reservations; unchanged IDs/DER/times/private public-point/HMAC meaning and working pre-rotation marker. Wrong context/failed/unknown counter prevents Seal. Atomic audit/active-key switch; retained backups still decrypt separately. M2-ROTATE-001/KEY-003 |
| E15 — definite/unknown commit | Fault before stage/switch/delete/audit/commit and sever acknowledgement afterward. Definite rollback keeps old set; unknown has no automatic replay/profile/publication/false rollback. Fresh offline admission reconciles actual state without retrieving old one-time credential. M2-AUDIT-001/BOOT-002/CRASH-002 |
| E16 — renewal boundary | No runtime renewal/write. Until separate CLI/audit action admission, expired material rejects rather than inventing remedy commands. Future admitted leaf renewal uses fresh key under same valid CA and full 30-day interval; no trust/cursor reset or unreviewed Migrate label reuse. M2-OPS-001/UPGRADE-002 |
| E17 — bounded resources/cleanup | All utilities fit four connections; waiting holds none, no extra lookup connection. Stream history/public DER within startup/operator budgets, measure actual tuple/index/disk/RSS versus coarse 32-MiB DER/16,904 encrypted-byte bounds. Deadline retains descriptors/owners until worker exit; uncertain cleanup sticky-shuts down. M2-BUDGET-001/OPS-001/002 |
| E18 — migration/redaction/evidence | Compatible manifest preserves original DER/time/context/cursor meaning; incompatible/unknown rejects, no silent recode/reset. Scan exact fixture secrets/DER/marker/SQL/caller-name canaries across private logs and public receipts; retain failure/skip provenance. Historical M1/isolated TLS codecs do not qualify durable acceptance. M2-UPGRADE-002/OPS-002/COMPAT-001 |

No new runtime test or fixture is executed by this design PR. Repository
foundation/link/lint/tooling/secret checks apply. Existing isolated typed codecs
and M1 certificate/marker tests retain their exact scope; do not rerun a full
native/client suite solely for these documents. Implementation will need focused
codec/profile/binding/lifetime/fault checks, followed by one exact-candidate
native/public/operator checkpoint at the applicable milestone. Complete manifest,
renewal/operator/private custody and #110/#112/#105 acceptance remain open.
