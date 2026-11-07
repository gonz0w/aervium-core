# Trust replacement quota boundaries

Approved scope: IAM-ROLE-001, IAM-ATOMIC-001, STS-SESSION-001 and M1-QUERY-001
in the approved M1 design. This extends the registered
[trust replacement helper](update-trust-document-contract.md) without changing
Core, dependencies, API behavior or report schema.

[AWS's published IAM quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)
(checked 2026-10-06) list a default role trust policy length of 2,048 characters,
adjustable to 8,192. This batch checks the implemented M1 default. Its exact
whitespace accounting and authorization/lookup/error ordering are local contract
evidence; no AWS reference execution or adjustable-quota support is claimed.

## Known state and accepted boundaries

`checkUpdateTrustQuota` receives the existing two roles, two sorted original
inline policies, independently supplied reader trust, bootstrap credentials and
the actual issued session. Reader trust must decode to the supplied source.
Clients, credentials, inventories and the fixed absent target must pass setup.
The quota generator requires an admitted UTF-8 JSON object beginning with `{`,
no existing Id, and room for its metadata and outer whitespace within the
131,072-character model limit. Invalid fixture setup fails before transport;
these constraints do not invent server grammar rules.

Only inert Id metadata made from literal `é` is added to the known trust.
Raw character counting excludes space, tab, CR and LF. Literal Latin-1 separates
Unicode character counts from UTF-8 bytes: the accepted maximum exceeds 2,048
bytes. The principal/action and executable trust remain unchanged.

Six initial public reads require complete ListRoles fields, exact reader policy
names and both original texts, the peer's empty policy inventory, and the live
session's complete GetRole. This independently proves the fixed alternate target
absent. Only the known probe-owned reader can be replaced or restored.

Four SDK replacements submit 2,047 characters, exactly 2,048 characters, the same
maximum again, and outer space/tab/CR/LF around that maximum. Every success has
six complete public reads. Only the reader's encoded trust may change; both
roles' IDs, names, ARNs, paths, dates, Description, duration and unsupported-field
absence, both original inline policies and live session access must survive.
Exact whitespace and trust text must round-trip through ListRoles and GetRole.
Successful repeated replacement demonstrates that previous trust is replaced,
rather than added to the new document's quota.

## Six signed overflow and lookup controls

The same structurally valid 2,049-character trust is submitted under bootstrap
and the actual session at three points:

| Target / state | Bootstrap response | Session response |
| --- | --- | --- |
| Known reader / original trust | LimitExceeded / 409 | AccessDenied / 403 |
| Known reader / whitespace-decorated full-limit trust | LimitExceeded / 409 | AccessDenied / 403 |
| Fixed absent role / full-limit reader trust | NoSuchEntity / 404 | AccessDenied / 403 |

Every signed IAM POST uses Version 2010-05-08 and forwards the actual session
token. Exact status, IAM namespace, Sender/code, bounded nonempty message and
correlated XML/header request ID must pass before six preservation reads.
An unexpected accepted replacement or corrupted response/state fails even if
final restoration succeeds. These checks distinguish document quota from model
admission and establish local authorization-before-lookup-before-quota ordering.

## Restoration and independent regressions

Restoration registers before the first attempted write, including expected
rejection. A fresh twenty-second background context submits only the independently
supplied original trust to the known reader and attempts original public state
verification even if that submission fails. Lost responses, caller cancellation,
failed restoration and persistent changed trust cannot become a pass. No peer,
inline policy or discovered resource/text becomes a restoration target.

Passing execution adds 83 calls: six baseline reads, six seven-call signed
controls, four seven-call SDK replacement/preservation controls, then one
restoration and six original reads. No user, role, policy, key or session is
allocated. Earlier 55-call lifecycle and 208-call rejection plans remain unchanged;
the composed replacement helper now makes 346 calls inside existing
session-current-policy-allow and encoded-role-policy-roundtrip cases. Ordered
161 SDK / 180 combined report inventories remain unchanged.

`TestUpdateTrustQuotaSDKSequenceAndCleanup` constructs the documents, 83-request
oracle and original/modified inventories independently of the quota generator.
Actual SDK signing/decoding checks exact forms, callers, IAM scope and token
forwarding. Synthetic parallel subtests cover every request's loss, post-ownership
cancellation, denied success/restoration, both roles' complete field corruption,
policy text/collection/marker corruption, and accepted/code/status/namespace/ID/
message corruption in all six signed controls. Final verification remains
mandatory after restoration failure. Twenty-six preflight scenarios prove
invalid clients, signers, inventories, source trust, character admission, quota
room and model room fail before transport.

## Focused validation and remaining acceptance

```sh
sh tools/go.sh test ./internal/probe -run '^TestUpdateTrustQuota' -count=1
sh tools/go.sh test -race ./internal/probe -run '^TestUpdateTrustQuota' -count=1
sh tools/go.sh run-tool staticcheck ./internal/probe
make check lint test secrets
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

New ordinary/race and related trust/required-input regressions pass. One ordinary
SDK/operator integration passes 180/180 against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43`, with the preceding role-quota batch's
exact ordered case inventory. Restoration, audit pairing/redaction, shutdown and
protected fixture cleanup pass. Required focused self-hosted CI and its exact
signed head are recorded in the PR. Full local quality, a second race-built
integration, native BSD and extended fuzz are not repeated for this leaf change.

Creation quota boundaries, local policy-count limits, broader grammar, session
inputs, cursor interleavings and final traceability remain open. Historical native/
fuzz sources retain their original pairs; final CLI/native/fuzz/artifact acceptance
stays separate. AWS reference and dedicated AMD64 performance remain deferred.
This batch does not close M1 or establish released C1/C2 equivalence. Documents,
credentials, raw responses and private audit captures stay in memory; published
reports contain booleans.
