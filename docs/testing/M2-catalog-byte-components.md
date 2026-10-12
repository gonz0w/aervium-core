# M2 canonical catalog byte component — bounded evidence

Tracked by [Core #219](https://github.com/gonz0w/aervium-core/issues/219) under
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Authority: [admitted projection contract](../milestones/M2-bootstrap-control-plane/catalog-projection-contract-v1.md)
and [C03/C12 Test Design](../milestones/M2-bootstrap-control-plane/catalog-projection-test-design-v1.md),
admitted by merged Core PR #218 at `58ad7ecde7982be6ddf74efcc205b8405b8b54ac`.
Requirements: M2-UPGRADE-002, M2-OPS-002, M2-BUDGET-001 and M2-STATE-002.

The isolated standard-library package `internal/catalogbytes` supplies Encode,
Validate and Digest for the contract's ASCII canonical JSON byte grammar.
It is not imported by any runtime, installer, SQL collector or public adapter.
The [structured source-bound receipt](M2-catalog-byte-components-2026-10-12.json)
records package/test/quality-script hashes, toolchain and focused synthetic results.
The signed PR candidate binds those exact implementation/test bytes; documentation
changes do not enlarge the earlier native schema receipt.

## Byte behavior and limits

Encode accepts exactly nil, bool, int64, ASCII strings, nonnil `[]any` and nonnil
`map[string]any`. It sorts object keys by byte order, preserves every array order,
emits exact control/quote/backslash escapes without HTML escaping and adds one LF.
Unsupported types, typed nil containers, non-ASCII and cyclic/deep values reject;
successful output is detached and no caller input is retained. Input containers
must not be mutated during a call; independent calls have separate state.

Validate observes raw JSON tokens, rejects duplicate keys before map assignment,
requires minimal signed 64-bit integer representations, and independently
re-encodes for exact-byte equality. Alternate escapes, whitespace, trailing data,
missing/extra LF, invalid UTF-8, surrogates/non-ASCII, fractions/exponents and
overflow reject. All errors are fixed ErrFormat/ErrLimit without input details;
Encode returns no partial bytes and Digest returns zero on rejection. SHA-256
covers the exact validated bytes, including LF.

Trusted caller limits cap input/output bytes, depth, total nodes including keys,
decoded string/key bytes and each array/object size. All limits are positive;
the component's recursion ceiling is 64. These structural codec limits are
implementation safeguards, not invented native catalog counts/field ceilings.
Future reviewed native profiles must choose/reconcile their own exact limits.
The JSON tokenizer can allocate a field within the overall input cap before
the narrower decoded-field check; buffer/tree overhead and native/server RSS
remain separate measurement gates. No stream/connection/query resource claim
follows from a slice-length check.

## Focused synthetic verification

Seven named regression families and eight tracked fuzz seeds cover:

- All 128 ASCII bytes, exact escapes, sorted mixed-case keys, signed integer
  extrema, empty/null distinctions and ordered arrays; standard-library encoder
  agreement with HTML escaping disabled, plus a Python-generated SHA-256 golden.
- Nested/escaped duplicate keys, malformed/trailing/nonminimal/non-ASCII input,
  unsupported values, no partial success and redacted canary-bearing failures.
- Inclusive exact budgets and one-under failures for bytes/depth/nodes/container/
  strings, object keys, escaped expansion and terminal LF; depth 64/65 and cycles.
- Detached output and 32 concurrent independent calls under the race detector;
  order/null/empty changes remain different canonical bytes/digests.

Local package tests, race tests, vet, staticcheck and gosec pass with pinned
Go 1.27.2 on macOS/ARM64. A four-worker, 30-second FuzzCanonicalBytes run passes
3,046,205 executions; accepted inputs match an independent standard-library
encoder and exact SHA-256, while rejects produce fixed errors and zero digests.
Private log/generated corpus provenance is hashed in the receipt, without raw
payloads. No failed component attempt or new crash regression was produced.
The existing full Go quality lane now includes this fifteenth Core fuzz target;
the routine 30-second run is not a ten-minute release checkpoint. Required CI
and maintainer review are recorded on the exact signed PR candidate in GitHub.

## Remaining acceptance

These are **C03/C12 byte/structural subsets only**. The package deliberately
does not validate a descriptor's top-level contract/profile/families, field or
hex allowlists, symbolic keys, native exact counts, set-family order/duplicate
records, query/source authority, generated objects, ACL semantics or actual
peer visibility. Canonical generic JSON `null` is a valid scalar; it is **not**
a permitted null catalog baseline. A digest of arbitrary canonical JSON does
not authorize startup or supply an expected fingerprint.

The source inventory and qualified SQL/controller/receipt remain byte-identical
to merged #218; `native_catalog_baseline` stays null and rejects product startup.
Complete C01–C14/M01–M16, native two-install/drift/profile/bounds, protected
snapshot/ownership/cleanup and public/operator/resource/release gates remain
open. No pgx/runtime wiring, database/VM/key/secret creation, dependency/workflow,
deployment or live system change. No unchanged full native/client checkpoint
was repeated. Historical native failures/advisories retain their own sources;
AWS and measured AMD64 performance remain deferred.
