# Provider management protocol 1.0

This design candidate covers remote Suite provider adapters. It governs the
Aervium-to-provider management hop. Existing AWS clients, DNS queries, packet
forwarding, appliance consoles, local privilege boundaries and agent protocols
keep their own contracts. No gRPC dependency, listener or certificate is added.

## Connection and identity

Use a configured private HTTPS endpoint and TLS 1.3 with mutual authentication.
Verify both chains, validity, configured trust roots and intended usage. Match
the server DNS SAN to the configured name and the client URI SAN to one enrolled
service identity. Use separate identities per trust scope. Refuse expired,
revoked, ambiguous or unverifiable identities. Rotate with bounded trust overlap,
retire old sessions and test revocation before admission. No early data,
redirects, ambient proxies, forwarded identity headers, cookies or bearer tokens.

Aervium authorizes the original principal and action before calling. The provider
authorizes every operation, including discovery, against the authenticated
identity and a locally enrolled [binding](README.md). Scope a resource ID to
that binding. The local mapping fixes the zone and record name, or the edge and
endpoint identities. Never accept tenant, role, credentials, native commands or
endpoint addresses from a caller as authority. Retain a restricted correlation
from the request ID to the cloud principal and operation in Aervium. Log only
identifiers, decision, generation, timing and outcome at the provider. No raw
bodies, keys or sensitive topology in shared evidence.

## Wire contract

Use HTTP/1.1 POST to exactly `/suite/providers/v1` without a query. One message
per request and reply. Require `Content-Type: application/json`, one decimal
Content-Length, identity encoding, no transfer coding or compression, and
`Cache-Control: no-store` on responses. Limit each header section to 8 KiB
and each body to 16 KiB. Cap total time at 10 seconds per attempt including
TLS, with at most one additional read-only attempt within a 20-second caller
budget. These are proposed interoperability limits for small control messages.
Native load and resource budgets still require review.

Use strict UTF-8 JSON without a BOM. Reject duplicate keys after decoding,
unpaired surrogates, non-ASCII field values, trailing data, non-integer number
tokens, case folding and unknown fields. Validate against the relevant
`$defs.request` or `$defs.response` in the [schema](v1.schema.json).
The exact version is `1.0`. Require bilateral support for new versions. New
fields need a negotiated schema revision and incompatible versions a new path.
No opportunistic fallback. [Example exchanges](examples.json) use invented IDs.

| Operation | Successful reply | Required behavior |
| --- | --- | --- |
| `capabilities` | `capabilities` | Return the binding's single kind and whether preview is allowed. Observation is mandatory. Discovery cannot expand grants. |
| `observe` | `observed` | Read one enrolled resource from current native evidence. Return its generation and typed current state. Null means verified absence within the authorized scope. |
| `preview` | `previewed` | Require a fresh observation and matching generation. Return current and proposed state with create, update or unchanged. No configuration change, allocation, lease or execution token. |

Match version, request ID and binding on every reply. Require the success
outcome for the requested operation or a correlated refusal. Match the
enrolled kind on capabilities and each non-null typed intent or state.
Refusals and null carry no kind. Use a fresh request ID per attempt.
It correlates messages only.
The opaque generation covers the binding, owner, resource, relevant topology,
boot context and policy. Change it on any relevant change, including restoration
and replacement. A generation for an absent record still covers its namespace.
Recheck after computation. Refuse inconsistent observations. A preview with
null current means create. Equal typed fields mean unchanged, otherwise update.
Proposed fields must equal the requested intent. No silent normalization.

For `private-a`, require the enrolled canonical name, a strict child of the
delegated zone, and one canonical unicast IPv4 address within its authorized
private range. For `edge-tcp4`, require distinct pre-bound source and destination
IDs and an admitted TCP destination port. The intent describes one allowed
flow. Refuse policy or topology effects outside this representation. Binding,
ownership, name, address and generation checks are semantic checks in addition
to structural schema validation.

## Failure and recovery

Reject bad TLS before HTTP. For malformed or uncorrelatable input send an empty
400, wrong path 404, method 405, oversized body 413, media type 415 or headers
431. Close on framing ambiguity. Unknown operations, unsupported versions and
other inputs outside the request schema receive an empty 400. Empty errors
carry no JSON body and have Content-Length zero. For a structurally valid
request, check binding and authorization before disclosing capability, resource
existence or generation. Denial takes precedence. Return 422 only for an
authorized, well-formed request for an unsupported capability. Send HTTP 200
for matching success or a correlated `refused` response as follows.

| HTTP | Code | Caller action |
| --- | --- | --- |
| 400 | invalid | Correct semantic input |
| 403 | denied | Stop. Unknown and unauthorized bindings are indistinguishable |
| 409 | conflict | Resolve ownership or scope conflict explicitly |
| 412 | stale | Observe again and prepare a new preview |
| 422 | unsupported | Report the missing capability |
| 503 | unavailable | Preserve last accepted service and report degradation |
| 503 | unknown | Reconcile uncertain native state before proceeding |

Only transient connection loss, timeout or unavailable permits the bounded
retry above. Treat unrecognized, mismatched, truncated or missing results as
unknown. Never substitute null, claim success or select a different backend.
Replaying an identical preview with unchanged inputs must give the same
semantic result, excluding correlation and timing.

**Writes are outside 1.0.** Reject apply, delete, import, ownership transfer
and credential management. Before admitting a write version, require separate
operator authority, immutable plan and generation checks, durable scoped
idempotency keys with conflicting reuse refused, persisted intent before effect,
operation lookup after lost replies, independently observed completion and
bounded recovery. Preserve local approval, rollback, retention and holds.

## Acceptance

Use the [paired examples](examples.json) as an offline structural oracle.
The stale case assumes current generation g7. Reject every item in `invalid`.
Wire tests must additionally inject duplicate keys, malformed frames, wrong
identities, replay after revocation, lost responses and version mismatch.
Test the [two product scenarios](README.md) against both local and remote
adapters with the same expected results. Independently verify no configuration
effects and continued standalone service during disconnection. Record actual
candidate revisions and native evidence before claiming interoperability.

For another service, propose one capability at a time. Name its product owner,
scope, generation inputs, native evidence and failure cases. Add a distinct
kind, closed schema and paired examples in a reviewed revision. Preserve
existing version behavior and make unsupported requests fail explicitly.

### Reproduce the fixture check

Use a draft 2020-12 validator that resolves local references within the same
schema document. The root union accepts either direction. It cannot determine
which direction is correct for a particular message.

1. Validate each request against `#/$defs/request` and each response against
   `#/$defs/response`. Reject all four objects in `invalid` as requests.
2. Require matching version, request ID and binding. Use the operation table
   above for successful responses. In the stale fixture expect `refused`
   with code `stale`. Check generation, proposed fields and change class for
   each successful preview.
3. Replace the observe response with its own request. The response schema
   must reject it. Then substitute a capabilities response with matching
   correlation fields. The schema accepts it as a response but the pair must
   fail the operation check. Change only the binding in a valid response
   and confirm the correlation check rejects it.
4. Record the validator and revision, paired outcomes and failures. These
   structural and correlation checks cannot verify transport, authorization
   or absence of effects.
