# Trust replacement document inputs

Approved scope: IAM-ROLE-001, STS-TRUST-001, STS-SESSION-001 and M1-QUERY-001
in the M1 operation contract and TDD. This advances the
[supported-input audit](M1-input-coverage-audit-2026-10-05.md) after the merged
[creation checks](create-role-trust-document-contract.md). No Core behavior,
API or dependency change.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
uses policyDocumentType for the required UpdateAssumeRolePolicy.PolicyDocument:
1–131,072 characters, admitting tab, LF, CR and U+0020–U+00FF. Its verified SHA256
is `c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
Earlier omission/explicit-empty and RoleName helpers retain their exact request
inventories. Model admission, trust grammar and the approved 2,048 non-whitespace
trust quota are separate checks. Error/authorization ordering below is local
contract evidence; it is not an AWS reference observation.

## Three successful replacements

`checkUpdateTrustLifecycle` receives independently known original roles, the
reader's two original inline policies and its original trust text. Setup requires
two roles, two sorted policies, decoded reader trust equal to supplied original
text and no case-insensitive collision with the fixed absent target used by the
negative helper. The unchanged `policyDocuments` generator requires a UTF-8 JSON
object beginning with `{`, no existing Id and room for both decorated forms.
These setup constraints do not define additional server grammar.

Six baseline public reads check the complete original role inventory, reader
policy names and exact documents, empty peer policy inventory and live session
GetRole fields. Restoration is registered before the first write. The helper
intentionally replaces only the probe-owned reader's trust three times:

| Document | Public assertion |
| --- | --- |
| Original trust with optional Id, outer tab/CR/LF/space, literal `~`, DEL, U+0080, `é`, U+00FF and `<>&` | Exact submitted text survives encoded XML/SDK retrieval |
| Original trust with ASCII JSON escapes for U+0100 and emoji Id | Escaped Unicode is admitted raw input, unlike literal above-range characters |
| First document padded with spaces to exactly 131,072 characters | Accepted model maximum and exact retrieval; 131,075 UTF-8 bytes distinguish characters from bytes |

After each successful UpdateAssumeRolePolicy, a separately constructed expected
role changes only AssumeRolePolicyDocument. All six public reads must match that
expected state, including exact trust text through both ListRoles and the live
session's GetRole. Expected document encoding uses percent-encoded spaces to
match the existing local IAM response convention. IDs, names, paths, ARNs, dates,
Description, duration and absent
unsupported fields remain equal to their independent originals. Both original
policy texts/names and the peer's complete role/empty-policy state survive.

The original trust is then submitted and all six original reads must pass before
the next replacement. Fresh twenty-second background cleanup always attempts
that same restoration and public verification after ownership, including a lost
write response or canceled caller. Restoration failure still attempts public
verification and fails the case. Cleanup cannot turn a failed attempt into a pass.
Only the independently supplied original text and known reader name are written;
no returned/discovered text or resource becomes a restoration target.

Passing execution makes 55 SDK calls: six initial reads, three fourteen-call
update/six-read/restore/six-read sequences, then one final restore and six reads.
It allocates no role, policy, key, user or session. Existing session access is
checked; this batch does not add fresh AssumeRole issuance for each decorated
form. Earlier public direct/root/deny/ExternalId issuance checks continue after
restoration. The optional metadata does not change the submitted trusted
principal, and the small decorated trust fits the non-whitespace quota. Spaces
at the model maximum do not consume that quota. Requests and encoded successes
fit existing 1-MiB bounds; the SDK success-envelope guard remains active.

## Twenty-eight signed controls

`checkUpdateTrustRejections` reuses the read-only rejection executor. Its exact
two-role baseline proves _trust-replace-absent is absent. Seven documents each
exercise both the original reader and that valid absent name under bootstrap and
the actual issued session:

- One-character scalar `0`: admitted length/characters, invalid trust grammar.
- VT, U+001F or NUL before the original trust: disallowed raw controls.
- Otherwise valid trust JSON with literal U+0100 or emoji Id: above the raw range.
- Original trust padded to 131,073 ASCII characters: adjacent model overflow,
  without increasing non-whitespace quota.

| Caller / target | Required local response |
| --- | --- |
| Bootstrap / reader | MalformedPolicyDocument / 400 |
| Bootstrap / absent role | NoSuchEntity / 404: lookup precedes parsing |
| Existing session / either role | AccessDenied / 403: authorization precedes lookup/parsing |

Every POST uses IAM Version 2010-05-08, the guarded loopback client and real
SigV4 signing; session controls forward the actual token. Strict raw checks
require exact HTTP status, IAM namespace, Sender/code, bounded nonempty message
and correlated XML/header request ID. Each response is followed by the six full
original role/policy/session reads. Independent bounded background final reads
also run after lost responses or cancellation. This helper never writes a repair
or adopts an unknown resource: an unexpectedly accepted replacement or changed
state fails, and the outer isolated workflow owns teardown.

Passing execution makes 208 calls: six initial reads, 28 seven-call controls and
six final reads. No successful mutation or allocation is expected.

## Evidence and remaining acceptance

The composed 263-call batch strengthens existing session-current-policy-allow
and encoded-role-policy-roundtrip entries. Ordered 161 SDK / 180 combined report
inventories remain unchanged. Documents, credentials, raw responses and private
audit captures remain in memory; published reports contain boolean metadata.

Independent 55/208-request fixtures construct documents and expected inventories
separately, exercise actual signing/SDK decoding and check exact forms, caller
scopes and token forwarding. They reject every-request loss, post-ownership
cancellation, denied restoration, persistent/corrupt trust, altered role fields,
policy text/name/marker corruption and accepted-input/error/status/namespace/ID
corruption. Final restoration/verification uses a fresh deadline and cannot hide
earlier failures. Invalid source trust, generator bounds, inventories, clients
and signer/token setup fail before transport. New independent synthetic subtests
run in parallel; earlier helpers and their request sequences are unchanged.

```sh
sh tools/go.sh test ./internal/probe -run '^TestUpdateTrust' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client local workflows each pass 180/180
against merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`. Ordered case
IDs/names match both each other and the preceding creation batch. Restoration,
audit pairing/redaction, shutdown and protected fixture cleanup pass. Foundation
and full local Go quality pass, including ordinary/race scripted regressions,
security analysis, bounded existing fuzzing and FreeBSD amd64/arm64 plus OpenBSD
amd64 cross-builds. The ordinary probe is restored afterward. The PR records the
exact signed Conformance head and required self-hosted CI.

Aggregate trust quota edges, broader grammar, remaining session inputs, cursor interleavings and
final field traceability remain open. Historical native/fuzz evidence retains
its original source pair. Final CLI/native/fuzz/artifact acceptance stays separate;
AWS reference and dedicated AMD64 performance remain deferred. This batch does
not close M1 or claim C1/C2 acceptance.

The later [trust replacement quota follow-up](update-trust-quota-contract.md)
adds an independent 83-call check after these unchanged 55/208-call plans, making
346 calls inside the existing report cases. It tests 2,047/2,048 admission,
adjacent overflow, repetition, whitespace and signed lookup/authorization ordering
with bounded original-trust restoration. Its focused local/CI evidence follows
the merged verification policy; the historical full/native evidence above keeps
its original source pair. Creation quota and final acceptance remain separate.

## Grammar follow-up

The [trust replacement grammar helper](update-trust-grammar-contract.md) adds a
separate 426-call plan after the unchanged 55/208/83-call document/quota helpers.
Five admitted forms retain/narrow the known principal, and 27 malformed documents
under two callers require atomic rejection and complete public preservation.
Fresh restoration writes only the supplied original reader trust and verifies
original state after failure. Earlier helper bounds and historical evidence retain
their source pairs; this does not extend old full/native acceptance to new heads.
