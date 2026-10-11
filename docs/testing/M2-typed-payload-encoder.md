# M2 isolated canonical typed payload encoders

Tracked in [Core #155](https://github.com/gonz0w/aervium-core/issues/155).
Design admission: [Core #152](https://github.com/gonz0w/aervium-core/pull/152),
merge `4498e0097323146127dda657b8a7c551fa707114`. The matching
[typed reader](M2-typed-payload-reader.md) was merged in
[Core #154](https://github.com/gonz0w/aervium-core/pull/154), merge
`8c805c0467f703508be9ed8450bc8e3ca47dc51c`. Its required CI passed at signed/DCO
head `e238c881d64a80dbda6f02ac4f25b0c30a8c229f`, run `38096745977`.
Authoritative [payload v1](../milestones/M2-bootstrap-control-plane/secret-payload-format-v1.md),
[original vectors](../milestones/M2-bootstrap-control-plane/secret-payload-vectors-v1.json),
[envelope v1](../milestones/M2-bootstrap-control-plane/key-envelope-format-v1.md)
and [TDD](../milestones/M2-bootstrap-control-plane/TDD.md) retain their boundaries.

## Implemented boundary

[`internal/secretformat/payload.go`](../../internal/secretformat/payload.go)
adds three pure internal plaintext codecs:

- `EncodeSigning`: IAM or STS purpose only; exactly 40 standard-base64 ASCII
  characters, strict decoding, nonzero 30-byte material and exact re-encoding
  equality. CR/LF, whitespace, padding and URL alphabet substitutions reject.
  The caller's SigV4 signing string and the stored raw material retain the
  admitted distinct meanings.
- `EncodeTLS`: CA or leaf purpose only; bounded canonical PKCS #8 DER input,
  validated with the same P-256 type/scalar/public-point/canonicality checks
  as the reader. Reject aliases instead of repairing or normalizing input.
  The API accepts DER, avoiding a new contract for arbitrary caller-constructed
  key objects. Certificate matching, chain, name, validity and identity binding
  remain separate requirements.
- `EncodePagination`: a by-value 32-byte HMAC key; reject the zero array.

Every success allocates a detached exact v1 frame. All failures return nil and
the existing fixed `ErrPayload`; no parser error or input is formatted. Callers
must keep returned plaintext out of diagnostics. There is no complete memory
zeroization guarantee, entropy claim or host-compromise protection. Material
generation remains the future owner's OS-backed random-source responsibility.

No production encryption/Seal, nonce, durable reservation, filesystem/database
write, listener, CLI or runtime caller is added. Encoding supplies no environment,
account, immutable record or wrapping-key authority. Future sealing still requires
admitted ownership and a confirmed durable consumed reservation. Original opaque
envelope and typed reader behavior, wire formats and module dependencies remain
compatible.

## Regression and fuzz traceability

| Test | Observable assertion |
| --- | --- |
| TestPayloadAdmittedVectors | Each encoder emits the exact five original golden frames, independently reconstructed and checked against admitted header/body/full hashes |
| TestPayloadEncodeSigningInputs | All 256 byte values at every position; permitted standard alphabet; lengths 0–80 except 40; zero material, CR/LF, padding and URL aliases; single nonzero raw-byte positive controls |
| TestPayloadEncodeTLSInputs | Two distinct additional public arithmetic P-256 fixtures retain key meaning; every golden DER truncation and existing unsupported/invalid/noncanonical reader fixture rejects without input mutation |
| TestPayloadEncodePurposesAndPagination | All 256 purpose values obey signing/TLS family boundaries; zero HMAC rejects, every single nonzero byte position admits |
| TestPayloadEncodeDetachedRoundTrips | All five purpose inputs survive authenticated round trips; caller input/output mutations do not alter encoded frames or repeated calls |
| FuzzTypedPayload | Existing bounded target also fuzzes encoder inputs, fixed nil rejection, independent exact-frame comparison and authenticated round trips; every accepted reader result re-encodes to its original canonical frame |

This covers the isolated encoder/input-conversion portion of **M2-PAYLOAD-001**,
with PRD-M2-ID-003/010/011/012 and M2-KEY-001 traceability. Public arithmetic
recipes are reconstructed in memory; no private DER/scalar/key is stored or
reported. Test-only fixture sealing remains in `_test.go`. The original proposal
receipt and earlier read-only component observations retain their exact scopes.

The [fuzz inventory](release-fuzz.md) remains fourteen Core targets and three
Conformance targets. This change expands `FuzzTypedPayload` assertions and seeds;
it does not add a target or enlarge historical eleven-target M1 receipts.
Required full CI runs existing public/developer suites, race tests, fourteen
bounded fuzz targets and BSD cross-builds at the final PR head. Use focused
secretformat race/fuzz and Go analysis locally; batch native/client/extended-fuzz
qualification at a meaningful durable-runtime milestone.

## Local observations and remaining gates

Local observation, 2026-10-10, pinned Go 1.27.2 on Darwin/arm64: secretformat
race/coverage passes at 97.3% package statement coverage. The focused ten-second
fuzz run passes 726,672 executions with four workers and a warmed local corpus
(112 initial entries, 50 new interesting inputs). These observations are portable
component checks, not native execution or extended release qualification.
The initial scanner rejected a direct length-expression conversion; the final
encoder bounds a named length before uint32 conversion and passes without a
suppression. Failed iteration logs remain in the local ignored audit directory.
Required foundation/analysis and final-head CI results are reported in the PR.

**M2-PAYLOAD-002** and **M2-KEY-003** remain open: authoritative locked row/context,
deleted/recreated identity, certificate/time admission, source/key lifetime
custody, confirmed reservation/fault behavior, restart, rotation/restore,
dump/WAL/log exclusion and independent retained public/client qualification.
DDL, time/certificate/reservation and operator formats still need review before
their product writes. Schema gate #110 and first-slice gate #105 remain open.
AWS comparison, dedicated native AMD64 measured performance and M1/M2 release
qualification retain their existing deferred/open disposition.
