# M2 isolated authenticated typed payload reader

Tracked in [Core #153](https://github.com/gonz0w/aervium-core/issues/153).
Design admission: [Core #152](https://github.com/gonz0w/aervium-core/pull/152),
merge `4498e0097323146127dda657b8a7c551fa707114`. Authoritative
[payload v1](../milestones/M2-bootstrap-control-plane/secret-payload-format-v1.md),
[original proposal vectors](../milestones/M2-bootstrap-control-plane/secret-payload-vectors-v1.json),
[envelope v1](../milestones/M2-bootstrap-control-plane/key-envelope-format-v1.md)
and [TDD](../milestones/M2-bootstrap-control-plane/TDD.md) retain their boundaries.

## Implemented boundary

[`internal/secretformat/payload.go`](../../internal/secretformat/payload.go)
adds `OpenSigning`, `OpenTLS` and `OpenPagination` to the isolated immutable
key ring. Each requires the correct purpose family, authenticates the existing
envelope using caller-supplied admitted context, and only then decodes the
bounded payload frame. Expected environment/account/record/key/purpose still
must come from authoritative locked state; this component supplies no such
state or native custody. The original opaque `Open` remains compatible.

Exact magic/version/flags/length and purpose agreement are mandatory. Signing
bodies are exactly 30 nonzero bytes converted to the canonical 40-character
standard-base64 SigV4 secret. Pagination bodies are exactly 32 nonzero bytes
returned by value. TLS requires canonical P-256 PKCS #8: inspect its bounded
algorithm wrapper before parsing unsupported key types; validate scalar/public
point and exact standard-library re-encoding. Go's parser may discard supplied
EC public-point fields; comparison with canonical re-encoding still rejects a
changed or omitted point. A TLS key alone admits no certificate chain, retained
identity, validity period or listener.

Every failure returns `ErrPayload` with a fixed message and an empty string,
nil private key or zero array. Underlying crypto/ASN.1 errors and input are
never wrapped. Successful output is detached from ciphertext and retained
ring state; callers must never format returned private material into reports.
This does not promise complete Go memory zeroization or host-compromise
protection. All new code uses the standard library; no module is added.

## Regression and fuzz traceability

| Test | Observable assertion |
| --- | --- |
| TestPayloadAdmittedVectors | All five admitted header/body/frame hashes; purpose-specific output; exact signing interpretation; repeated opens and mutation of returned bytes/private keys do not change retained state |
| TestPayloadAuthenticatedMalformedFrames | Positive AEAD controls for malformed plaintext; every golden truncation; appended bytes; header fields/flags/version/uint32 lengths; unknown or mismatched purposes; maximum/oversized payloads reject |
| TestPayloadSigningAndHMACBodies | Zero, wrong-length and text-instead-of-raw bodies reject without partial output |
| TestPayloadCanonicalTLS | Wrong algorithms/curves, SEC 1/PEM, trailing DER, attributes/version, zero/order scalars and inconsistent public point reject; exact 4-KiB limit stays bounded |
| TestPayloadEnvelopeAndContextBinding | Each context binding, changed header/nonce/ciphertext/tag, truncated/appended envelopes, wrong/absent rings and authenticated purpose cross-pairs reject |
| TestPayloadWrongReaderAndPurpose | All 256 purpose values respect each typed reader's admitted purpose family |
| TestPayloadOpaqueEnvelopeVectors | Original seven opaque vectors remain valid at the envelope boundary and reject at the typed boundary |
| FuzzTypedPayload | Authenticated arbitrary bounded plaintext returns canonical detached typed material or a fixed empty rejection; accepted bytes preserve type, reject changed tag/record and every other authenticated outer purpose; no input mutation |

This covers the read-only portion of **M2-PAYLOAD-001** and **M2-KEY-001**,
tracing PRD-M2-ID-003/010/011/012. The original design receipt's 809 standalone
observations are historical proposal evidence; these are tests of the actual
component. Fuzz seeds include all five typed goldens. Test-only fixture sealing
uses public patterns and exists only in `_test.go`; product has no Seal path.
The full risk-sensitive lane adds a 30-second `FuzzTypedPayload` run to the
[fourteen-target Core inventory](release-fuzz.md). Historical eleven-target M1
and thirteen-target Core receipts keep their original inventories.

Focused local verification uses the secretformat unit/race tests and bounded
new-target fuzzing, plus an existing developer TLS lifecycle isolation scenario.
Run foundation/lint/tests/secrets and Go analysis checks; required full CI runs
the public/developer suites, race checks, all fourteen bounded Core fuzz targets
and BSD cross-builds once at the final PR head. Do not repeat an unchanged
passing full local suite. Portable execution and cross-builds supply no native
FreeBSD database/custody or OpenBSD durable-runtime qualification.

## Remaining gates

Local observation, 2026-10-10, pinned Go 1.27.2 on Darwin/arm64: foundation,
lint, 68 foundation tests and redacted secret scan pass. Go formatting/module,
vet/build, staticcheck, govulncheck and gosec checks pass, including the existing
FreeBSD-specific analysis selections. Secretformat race/coverage passes with
97.4% package statement coverage (81.8% in the defensive TLS decoder); no
100% semantic/native acceptance is asserted. The final focused new-target run
passes 870,863 executions over ten seconds with four workers and a previously
generated local corpus. Developer TLS lifecycle and issuer-binding isolation
tests pass. Required full PR CI remains a separate exact-head check.

Earlier iteration logs retain the rejected deprecated raw key-field use, a
sandbox DNS failure fetching the public Go vulnerability database, and the
scanner's unsigned length-conversion finding. The final code uses supported
key serialization/validation APIs and a bounded signed length comparison;
analysis passes with network access. No scanner suppression or dependency
upgrade was used. These local observations do not create native receipts or
qualify the extended release-fuzz checkpoint.

This reader PR implemented no payload encoder or signing-string-to-material
conversion. The subsequent [isolated encoder component](M2-typed-payload-encoder.md)
adds that writing/input-conversion side of M2-PAYLOAD-001 with separate evidence.
No production sealing, reservation counter, file creation, database DDL/writes,
CLI or listener is implemented. No runtime callers use these components yet.
M2-PAYLOAD-002 and M2-KEY-003 remain open: certificate/row/time bindings,
native custody/lifetime ownership, confirmed durable reservations and faults,
restart, restore/rotation, dump/WAL/log exclusion and independent public/client
acceptance require their separate admitted implementation/evidence.

Broader schema gate #110 and first-slice gate #105 stay open. AWS comparison,
dedicated native AMD64 performance and M1/M2 release qualification retain their
existing open/deferred disposition.
