# M2 typed secret payload — version 1

Status: Admitted for isolated codec implementation, 2026-10-10; owner @gonz0w.
Review: [Core #151](https://github.com/gonz0w/aervium-core/issues/151),
slice of [schema/payload gate #110](https://github.com/gonz0w/aervium-core/issues/110).
Parents: [PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md),
[ADR-0004](../../adr/0004-m2-local-key-custody.md),
[admitted envelope v1](key-envelope-format-v1.md).

Maintainer approval: [Core PR #152](https://github.com/gonz0w/aervium-core/pull/152),
merge `4498e0097323146127dda657b8a7c551fa707114`.
The original vector receipt preserves its exact historical candidate contract
hash and standalone-probe provenance. Its bytes remain unchanged here.

Maintainer merge admits the plaintext codecs below for isolated component
implementation. This candidate adds no product implementation or sealing API.
The full initial DDL, ownership/foreign keys, identities/generations, time,
reservation protocol, certificate lifecycle and operator formats remain subject
to separate review before their corresponding product use. Envelope v1 is
unchanged; its opaque 1–16,384-byte component limit is a ceiling, not permission
to consume arbitrary authenticated plaintext as a signing or TLS key.

## Exact binary frame

The plaintext inside one envelope is one binary payload, never JSON, PEM,
base64, a serialized Go object or a concatenation of payloads. All integers are
unsigned big-endian, with no padding or optional fields.

| Offsets, inclusive | Bytes | Meaning |
| --- | --- | --- |
| 0–7 | 8 | ASCII `AERVPAY` followed by NUL (`4145525650415900`) |
| 8–9 | 2 | payload codec version, uint16 = 1 |
| 10 | 1 | purpose, identical to the expected envelope purpose |
| 11 | 1 | reserved flags = 0 |
| 12–15 | 4 | body length, uint32, excluding this 16-byte header |
| 16 onward | body length | exactly one purpose-specific body |

Require exactly `16 + body_length` available bytes. Validate total bounds,
magic, version, purpose, flags and length before any purpose decoder or
length-driven allocation. Codes zero and 6–255 reject. Reject short headers,
empty bodies, truncation, appended bytes and arithmetic overflow. Writers emit
these exact bytes; readers neither repair nor silently normalize another
encoding. The minimum admitted frame is 46 bytes, the maximum is 4,112 bytes;
TLS inputs still require the semantic checks below, even within that bound.

## Purpose bodies and canonical conversion

| Purpose | Body | Exact or maximum body bytes | Frame bytes |
| --- | --- | --- | --- |
| 1 — IAM signing, including bootstrap | raw signing material | exactly 30 | 46 |
| 2 — STS signing | raw signing material | exactly 30 | 46 |
| 3 — TLS CA private key | canonical PKCS #8 DER, ECDSA P-256 | 1–4,096 | 17–4,112 before semantic rejection |
| 4 — TLS leaf private key | canonical PKCS #8 DER, ECDSA P-256 | 1–4,096 | 17–4,112 before semantic rejection |
| 5 — pagination HMAC key | raw HMAC-SHA-256 key | exactly 32 | 48 |

Production material comes from the OS-backed cryptographic random source.
Reject all-zero signing/HMAC bodies as invalid material; length and this check
cannot establish entropy. Synthetic patterns in the vector receipt are never
used in a running service. No key identifier, user/role name, account, expiry,
session token, certificate, wrapping key or nonce belongs in a payload body.

For purposes 1 and 2, convert the decoded 30 bytes to the **40 ASCII characters**
returned to a caller and used by SigV4 using standard padded base64
(`base64.StdEncoding`); 30 bytes require no `=` padding. The signing key is
that exact string, not the raw 30 bytes. A later codec converting an in-memory
signing string to material must require 40 characters, the standard alphabet,
strict decode and byte-for-byte re-encoding equality; reject whitespace, CR/LF,
other alphabets, padding, alternate lengths and repairs. This matches current
generated bootstrap, IAM and STS credentials; it does not import developer
credentials or require every AWS credential to follow this local format.

An STS token is disclosed once. Preserve only its existing SHA-256 token hash
and original expiry in later authoritative session metadata. Do not persist
the plaintext token here or regenerate a token for an existing session.
The cursor body supplies the existing HMAC algorithm with exactly 32 key bytes;
cursor bytes and bindings keep their separately reviewed public contract.

For purposes 3 and 4, use standard-library `x509.ParsePKCS8PrivateKey` and
require `*ecdsa.PrivateKey` with exactly P-256. Reject RSA, Ed25519, other curves,
PEM, SEC 1 DER alone, malformed/trailing ASN.1 and unsupported attributes.
Require `1 <= D < N`, a valid non-infinity public point and equality of the
public point to `ScalarBaseMult(D)`; do not accept an inconsistent public/private
pair. Re-encode with `x509.MarshalPKCS8PrivateKey` and require exact equality
with the original body. This defines the admitted canonical DER for the pinned
Go implementation; changing its output requires format compatibility review,
not silent rewriting at startup. The vector fixes the current 138-byte DER.
No private DER or private scalar may appear in routine reports/errors.

## Envelope, row and certificate admission

Obtain expected environment/account, immutable secret-record ID, wrapping-key ID
and purpose from admitted locked state. Authenticate the unchanged envelope v1
with that expected context **before** interpreting plaintext. Then require its
payload purpose to equal both expected and envelope purposes, validate the
codec and only then expose the typed result internally. A valid tag cannot
override a mismatched purpose, unknown payload version or invalid key type.
Return no key/partial plaintext on failure, and a fixed redacted classification;
do not format parser errors with input, SQL arguments, DER or key objects.

The later DDL must give each secret row immutable ownership and prevent reuse
of a deleted record's binding. Rotation preserves payload bytes, purpose,
record/environment/account identity and validated key meaning, while using the
new wrapping-key ID and a confirmed new-key encryption reservation. Restore
replaces signing authority and TLS/cursor trust as specified in the EDD; it
cannot treat decryptable old payloads as permission to reactivate old authority.

Decoding a TLS private key alone does not qualify a retained TLS endpoint.
Before listener admission, require the expected CA/leaf public certificate rows,
match their ECDSA P-256 public keys to the corresponding decoded keys, verify
the chain/signatures, CA constraints and signing usage, leaf server-auth usage
and configured loopback names/IPs, validity under admitted non-regressing time,
and the approved stored certificate/identity/version bindings. Fail closed on
expired or mismatched material. Exact certificate storage, renewal, lifetimes
and operator remedy are remaining schema/operator review, not an invented
renewal command or permission to copy the developer 24-hour lifetime.

Before any future production encryption, validate and canonicalize the entire
typed frame, acquire environment/account ownership and consume a **confirmed
durable** reservation under the admitted EDD/envelope contract. Failed or
ambiguous reservation forbids Seal; rollback or sealing/process failure never
reclaims a consumed attempt. An isolated frame encoder is not a production
Seal path. No product Seal API is admitted by this PR.

## Test Design and checked evidence

[The synthetic receipt](secret-payload-vectors-v1.json) records five golden
frames (one per purpose), their header/body/full hashes, signing-string
conversion checks, canonical P-256 PKCS #8 validation and named negative cases.
Public recipes use ascending octets and a public arithmetic P-256 scalar-one
fixture. Private DER is reconstructed in memory and only hashes are reported.
The standalone proposal probe source is archived in the receipt; it is not a
product parser. Its rejection results establish proposal consistency, not
implemented component, envelope crypto, database or native acceptance.

Requirement mapping: PRD-M2-ID-002/003/008/009/010/011/012;
M2-KEY-001/003, M2-STATE-002, M2-RESTORE-002, M2-ROTATE-001,
M2-UPGRADE-002 and M2-OPS-002. Add **M2-PAYLOAD-001** for the isolated future
codec: golden bytes for each purpose; every integer/length/header boundary;
unknown/mismatched purposes/versions/flags; raw-vs-text signing interpretation;
canonical input conversion including aliases and CR/LF; zero material;
PKCS #8 alternatives/trailing/attributes, wrong curve/type, invalid scalar or
public point; purpose cross-pairs after successful envelope Open; fixed errors
and no partial result. Fuzz bounded parsing when the actual codec exists.

Add **M2-PAYLOAD-002** for future integration: locked secret-row binding and
deleted/recreated identities; retained CA/leaf matching, trust/name/time checks;
restart with all five secret types; rotation byte/key-meaning preservation;
restore invalidation; confirmed reservation prerequisite and fault barriers;
known-fixture plaintext exclusion from dump/WAL/logs/diagnostics and failed
delivery paths. Core owns component/native/operator evidence; Conformance owns
independent retained public credentials, sessions, TLS and cursor behavior.
Neither new ID nor the broader TDD gates is passed by this design probe.

Only payload v1 is proposed. A startup reader must reject an unknown payload
before listeners bind; no plaintext fallback, automatic migration or down
conversion. The schema/version manifest must name payload v1 alongside the
unchanged envelope v1 before use. Backup codec, DDL and reservation/time formats
remain unadmitted. M1/M2 releases, AWS comparison and measured AMD64 performance
retain their separate open/deferred gates.

The [isolated read-only typed component](../../testing/M2-typed-payload-reader.md)
implements authenticated decoding under a subset of M2-PAYLOAD-001. The
[isolated encoders](../../testing/M2-typed-payload-encoder.md) implement the
canonical input-conversion/frame side. No production Seal path or complete
M2-PAYLOAD-002 runtime admission follows from these components.

## Endpoint storage/profile refinement

The [endpoint trust/cursor candidate](endpoint-trust-schema-v1.md), under Core #211,
proposes storage/lifecycle bindings for purposes 3/4/5 without changing this
admitted plaintext format. [E01–E18](endpoint-trust-schema-test-design-v1.md) remain
planned; complete manifest/operator/private/native/public admission still applies.
