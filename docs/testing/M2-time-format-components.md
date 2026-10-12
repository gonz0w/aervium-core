# M2 isolated UTC metadata and arithmetic

Scope: [Core #203](https://github.com/gonz0w/aervium-core/issues/203), bounded under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [time-state v1](../milestones/M2-bootstrap-control-plane/time-state-contract-v1.md)
and [ADR-0005](../adr/0005-m2-durable-time-admission.md), admitted in
[Core PR #202](https://github.com/gonz0w/aervium-core/pull/202), merge
`696ce2dd2d666b1b1502e99b86f142387a6d063a`.

`internal/timeformat` implements **detached metadata only**: immutable private
seconds/nanoseconds fields, exact supplied-time-to-UTC conversion, scalar extraction,
UTC reconstruction, lexicographic comparison and checked positive-second addition.
Its zero value is the valid epoch; it cannot stand for a missing database row or
an ignored constructor error. Invalid pairs never normalize into another instant.
No UnixNano or floating-point arithmetic is used. Arithmetic retains nanoseconds
even beyond year 2262 and rejects nonpositive additions or year-9999 overflow.
The generic addition method does not validate session duration/policy/quota limits.

No observation/Now, clock source, monotonic lifetime, persisted floor, database
receipt, SQL/grant/manifest/serialization, session/certificate check, Seal ticket or
production admission API exists here. A caller-supplied/converted UTC pair grants
no authority. No runtime imports this package yet; M1 developer clocks and public
wire/default/expiry behavior remain unchanged.

## Portable coverage

| Test | Observable subset |
| --- | --- |
| TestTimestampBounds | Valid epoch/fraction/last-instant fields, invalid range/normalization/64-bit extremes, fixed errors and valid epoch zero value |
| TestUTCCalendarConversion | Independent calendar oracles at epoch, 2000/fraction, 2038, 3000 and 9999; supplied offset instants canonicalize exactly to UTC; missing/pre-epoch/over-range Go times reject |
| TestLexicographicOrder | All 100 ordered combinations of ten boundary pairs agree with independent Go UTC Before/After, including equality, subsecond and cross-second order |
| TestPositiveSeconds | Fraction preservation, exact final capacity, large seconds without Duration overflow, independent bounded Go Add oracle and nonpositive/overflow rejection |
| TestImmutableCopies | Value copies and detached scalar changes cannot change the original or retained copy |
| TestMonotonicMetadataDiscarded | A supplied monotonic-bearing Go time converts to exactly the wall UTC value without retaining monotonic information; it is not an admitted clock |

These are portable T01/T02 subsets of the [planned Test Design](../milestones/M2-bootstrap-control-plane/time-state-test-design-v1.md),
not complete M2-TIME-001 or M2-STATE-002. Host race execution of immutable arithmetic
does not prove a concurrent clock/database gate or native platform acceptance.
The existing exact-expiry diagnostic/session audit-ID and AssumeRole XML/audit
redaction tests are selected M1 component regressions, not durable public integration.

The first local attempt failed Go vet on an always-false method-to-nil comparison
in the new copy test; that test assertion was corrected before successful checks.
Its failed output remains in the private development audit and is not counted as a
pass. The final candidate's portable inventories/source/log hashes and actual
validation are recorded in the [component receipt](M2-time-format-receipt-2026-10-12.json).
Required signed-head PR CI is recorded in the PR/issue; it does not turn platform
skips or existing native receipts into new clock evidence.

## Remaining admission

All integrated T01/T02 SQL/role/context and T03–T16 clock/DB/commit/crash/expiry/TLS/
public/restore/resource/redaction cases remain open. No database, VM or live-system
change occurred. Full #110 schema, #112 durable state/audit, #106/#107 ownership and
#105 runtime acceptance remain open. No new dependencies, fuzz target or CI/workflow;
the existing conservative full CI remains required for this new component. AWS
comparison and dedicated AMD64 performance remain deferred.
