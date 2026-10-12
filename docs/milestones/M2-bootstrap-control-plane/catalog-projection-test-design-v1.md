# M2 catalog projection — focused Test Design v1

Status: Admitted design through Core PR #218, 2026-10-12; full C01–C14 cases
remain planned. [Portable byte evidence](../../testing/M2-catalog-byte-components.md)
covers only the canonical grammar/structural-budget subsets of C03/C12.
Review: [Core #217](https://github.com/gonz0w/aervium-core/issues/217)
under [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [projection contract](catalog-projection-contract-v1.md),
[admitted manifest](schema-manifest-v1.md), [M01–M16](schema-manifest-test-design-v1.md)
and approved [TDD](TDD.md). No complete native baseline or passing catalog drift
case is asserted by this documentation PR.

## Fixtures and independent expectations

After design admission, use the exact reviewed initial SQL in two new disposable
PostgreSQL 18.6/FreeBSD installations. Use pinned package/options, authenticated
OS patch provenance and actual runtime/migrator peer logins. Change OID allocation
history outside the scoped application objects before the second install; record
that the relevant OIDs/generated numeric names actually differ. Compare symbolic
output with independently reviewed source/native records. A comparison of two
identical omissions is not complete baseline evidence.

The earlier [172-observation receipt](schema-native-fixture-receipt-2026-10-12.json)
retains its exact source and limits. It is not the expected complete descriptor.
Retain failed/skipped attempts and private linkage provenance. Do not include
password hashes, real keys/credentials/customer rows, raw error text or host
inventories in public evidence. Synthetic body/expression canaries are scanned
through redacted failures. All database connections fit the four-connection
total; qualify server/client resource bounds and confirm process/socket/key/guest
teardown. QEMU correctness does not qualify measured AMD64 performance.

| Case | Observable criteria / mapping |
| --- | --- |
| C01 — two complete installs | Every mandatory family and source/generated object is independently reconciled; actual OIDs/RI/TOAST numeric names differ while canonical bytes/digest match. Record exact native counts and byte limits, not a guessed or partial profile. M01/M02; M2-STATE-002/UPGRADE-002 |
| C02 — source/profile authority | Null/partial/wrong-version baseline, changed query/profile/source binding or database-supplied expected digest rejects before private use. Equal version/source metadata cannot excuse changed catalog semantics. M02/M10; M2-UPGRADE-002 |
| C03 — encoding and keys | Independent encoders agree on escaping/hex/LF/minimal integers, null versus empty and set ordering; unknown/missing/duplicate family/field/key, odd/uppercase hex, changed ordered columns/keys/arguments/configuration reject. No order change is normalized away. M02/M13 |
| C04 — scope and linkage | Extra reserved schema, outside-owned object, same-named overload, wrong/unresolved OID target, reciprocal row/array/TOAST mismatch, extra internal edge or extension-created app object rejects. Unresolved outer references remain visible failures. M01/M11 |
| C05 — constraints and columns | Independently fault NOT NULL/enforced/validated/deferral/inheritance/period/action/match and each ordered key/equality operator; CHECK definition, C collation/provider/version, dropped/default/missing/generated/identity slot and nullability changes reject. Preserve state when rolling back each disposable fault. M11 |
| C06 — indexes | Every explicit/backing/TOAST index reconciles; extra/missing index, key/INCLUDE order, expression/predicate, opclass/collation/order/null flags, null-distinctness, uniqueness/immediacy or valid/ready/live changes reject. The live-session kind=4 predicate cannot be omitted. M11 |
| C07 — functions | Independently replace body, signature/result/argument names or modes, owner/language/config/search-path order, defaults/support/transform, strict/security/leakproof/parallel/volatility/cost flags; all mismatches reject even if function name/version is unchanged. Stored body bytes, not re-executed output, are compared. M07/M12 |
| C08 — generated objects and denial inventories | Disable/rebind/duplicate stock RI triggers or change event/deferral/argument flags; add user trigger/rule/RLS policy/view/sequence/domain/procedure/partition/inheritance/default. Exact slots/counts and absence inventories reject, including unexpected associated internal objects. M01/M11 |
| C09 — current ACLs | Null versus explicit empty/default ACL, PUBLIC/owner/extra login grant, grantor/option change and column/table effective privilege interaction are independently checked. Actual row/array effective rights obey pinned element resolution; row-type PUBLIC grant rejects. No ACL-string-only acceptance. M06/M09/M12 |
| C10 — defaults and memberships | Poison each creator global/per-schema default or other object-class default; add inbound/outbound membership and each admin/inherit/SET flag, predefined privilege, extra ownership or outside explicit grant. Both representation and effective rights reject. M04/M09/M12 |
| C11 — actual-role visibility | Collect every required readable family as each real peer login, with current_user=session_user; wrong peer/role/database/socket, permission errors, hidden/missing fields and unresolvable joins reject. Masked pg_roles password is never password-absence evidence; no pg_authid grant/helper is added. Preserve any blocking visibility finding for #108/#109/#111/#112 review. M09/M12 |
| C12 — exact overflow/bounds | Missing, duplicate, expected+1 and equal-count substituted records reject; each field/nested array/record/descriptor cap is faulted at the admitted boundary and one over. No substring truncation, unbounded aggregate/page or silent row omission. Record actual time/RSS/connection use; server sort/deparse is not bounded solely by output LIMIT. M13/M16; M2-BUDGET-001 |
| C13 — snapshot and pre-use drift | In later product integration, race DDL/role changes at discovery, lock acquisition, snapshot and protected use; timeout/custody/connection loss prevents admission. Confirm owned workers/connections exit before release; uncertain cleanup stays terminal. A detached matching descriptor never authorizes bind/decryption. Product protocol remains #112. M13/M14 |
| C14 — provenance/redaction | Record exact signed extractor/comparator/SQL/query/profile hashes, independent inventories, both installs, settings, named pass/fail/skip results, limits and teardown. Scan synthetic canaries in failures/public reports; raw linkage is private and contains no password/data rows. No broader runtime, native resource, release, AWS or performance claim from documentation or an incomplete receipt. M16 |

Use transactional rollback for safe disposable metadata faults where possible;
restore-and-recompare after each confirmed rollback. Nontransactional connection,
ownership or cleanup faults require a fresh disposable fixture and explicit
uncertainty classification. Never repair a live database or call success after
unconfirmed rollback/cleanup. Keep actual SQL/permission failure classification
separate from controller expectation failures, following the prior receipt.

This documentation-only proposal runs required foundation/link/lint/tooling/
secrets checks and exact-source preservation verification. No unchanged full
native/client suite is repeated. Later bounded collection qualifies C01–C12/C14;
C13 and full startup/private/operator/public acceptance retain their separate
integration ownership. A collector baseline alone closes none of #108/#109/#112.

The proposed [role-slice RS01–RS09 matrix](catalog-role-slice-test-design-v1.md)
refines role/membership/setting subsets of C01/C02/C03/C04/C10/C11/C12/C14.
All RS cases remain planned; no broader C case changes to passing from this
documentation. Complete ten-family collection and product C13 stay separate.
