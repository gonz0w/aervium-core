# Durable runtime read source v1

This source continuation composes the adopted account-anchor, independent time,
key-custody, audit and sustained-worker designs for **STS GetCallerIdentity**.
It grants no native acceptance or execution authority. The installed transaction
catalog and durable activation gate remain compiled false, before acquisition.

## Original request boundary

The fixed service owner retains its worker, three connections, keys and locks.
One request uses one service epoch of at most five seconds. The private `R`
exchange charges two ownership checks per stage against the same 64-check epoch;
it does not renew a failed dependency, reset an incomplete frame or redial.

`BeginRead` checks the original runtime session, starts its fixed Read Committed
transaction, locks the original account anchor and checks the exact manifest.
The parent then confirms time through the independent bookkeeping connection.
`LoadRead` checks that exact committed watermark and fully reloads current stored
relations while the original outer transaction stays open. Its returned metadata
is detached, not authority; the child retains its own time, audit counters and
copied live-ID set. It reserves one worst-case 2,048-byte result against the
10,000-record / 16,777,216-byte pending limits before the parent decision.

The original parent checks its retained sources, opens current typed material
with its actual held ring and confirmed time, and verifies the original request
using SigV4. It re-resolves current credential status, generation, owner,
immutable principal/role identity and temporary expiry from the same held state.
GetCallerIdentity bypasses action-policy denial, matching the existing public
contract. Startup hydration and M1 identity maps never authorize a request.

`CompleteRead` accepts only the fixed STS result shape and exact loaded time,
checks referenced live IDs and current counters, assigns the next full uint64
sequence, inserts one canonical result event, updates exact export counters and
requires the original exact positive COMMIT. Only then may the Query serializer
emit success or an admitted authentication failure. Unknown COMMIT, expired
positive acknowledgement, failed source guard or uncertain rollback prevents
response delivery and retains shutdown ownership. No operation is retried.
Public syntax/body-limit rejections occur before database admission and create
no new pre-database audit obligation.

## Pre-key provisioning and command routing

Protocol 6 also adds installer-only `InspectFresh`: the exact manifest and all
17 application relations must be empty on the original owned connection before
key creation. Both parent and child retain their own successful same-attempt
inspection; registration still repeats its emptiness check. A detached comparison
or caller flag cannot supply this provenance.

`FreshReadbackMatches` compares the prepared bootstrap/material DTO with detached
hydration only. The original producer separately requires its own exact original
COMMIT, final reservation ordinal and confirmed watermark. Audit hydration retains
validated summary counts/bytes, not a claimed byte-for-byte audit echo.

The adopted executable name is `aervium-ctl`. Its provision route calls the actual
fixed root producer and returns the derived profile path only after confirmed
owned cleanup. It accepts no credential, entropy, SQL or readiness callback.
Start now routes to fixed foreground source with the same original service owner,
IPv4 listeners on configured IAM/STS ports, an original-owner TLS signer and
bounded HTTP admission/drain. Status routes to its distinct finite read-only
compatibility composition; it does not reuse the mutating restart owner. All
three command routes still refuse before acquisition at the compiled native gate.

TLS receives a detached public key and the private fixed signer, never a raw
startup private key. Each Sign uses one current TLS-only original outer read,
independent confirmed time, current typed material and original guards, then one
P-256/SHA-256 signature and exact read-only COMMIT before delivery. TLS is not an
identity action and writes no invented audit event. The signer starts with private admission disabled. Only final owner/listener
admission enables it under the same stop mutex; stopping closes it under that
mutex. Pending Sign entries are joined before release; closing admission does
not infer completion.

The fixed command creates its internal original custody context before acquisition.
Before positive owner publication, external cancellation/SIGINT/SIGTERM wins the
same admission mutex and cancels that original startup context, preventing later
helpers/worker acquisition. After positive publication, a stop notification latches
admission/liveness false and captures one five-second shutdown ceiling.
The publication/stop race is resolved by the same latch. No stop replaces an owner
context or revives an expired operation. Existing
requests drain under their original epochs, HTTP Serve and signer entries must
positively join, and owner Stop/close uses the same captured ceiling. Only after
confirmed joins or retained uncertainty is the internal context canceled. Any
failed/expired join retains ownership and produces recovery-required. No second
signal renews cleanup or kills unrelated work.

The STS listener reaches the actual held GetCallerIdentity path. The IAM listener
returns unavailable; `/readyz` remains unavailable while durable IAM and export
reconciliation are missing. `/livez` reflects only the bounded foreground source
liveness latch. No full API or durable-release readiness is claimed.

## Remaining functional and qualification boundaries

This is a real held STS request source path, not a completed durable release.
Four Console IAM reads, raw stored trust-document retrieval, durable pagination,
policy authorization for those reads and all IAM/AssumeRole mutations still need
fixed transaction implementations. No new handler returns simulated success.
The fixed foreground listener/signer/drain source is implemented, but actual TLS,
HTTP delivery, background-driver and native join behavior remains unqualified.
Full readiness additionally needs durable IAM and export reconciliation source.

Native source/ACL/kernel/driver/catalog/flush/join qualification, actual PostgreSQL,
private material use, complete positive DER/private-open fixtures and public
workflow execution remain unrun. Shared-host aggregate fixtures and publication
remain held for the historical containment issue. Commands remain disabled.

## Later source continuation

The incomplete IAM/export statements above describe checkpoint `be0693b`. The [durable IAM/export continuation](durable-iam-source-v1.md) connects those functional source paths without changing the native/activation or operational qualification holds.
