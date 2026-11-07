# Role inline-policy document inputs

Approved scope: IAM-ROLE-001, IAM-POLICY-001/002, STS-SESSION-001 and
M1-QUERY-001 in the M1 operation contract and TDD. This advances the
[supported-input audit](M1-input-coverage-audit-2026-10-05.md) after the merged
user-document batch. No Core behavior, API, dependency or report-schema change.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
uses the same policyDocumentType for PutRolePolicy and PutUserPolicy: 1–131,072
characters, with tab, LF, CR and U+0020–U+00FF admitted. Its verified SHA256 is
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
Earlier omission/explicit-empty coverage remains unchanged. Model admission
alone does not satisfy policy grammar or aggregate non-whitespace quota.
Local authorization/error ordering below is not an AWS reference observation.

## Three positive documents

`checkRolePolicyDocumentLifecycle` receives the independently known two roles
and sorted original read/second names/texts. The shared `policyDocuments`
generator preserves the earlier user documents exactly: valid UTF-8 JSON object
text beginning with `{`, no existing Id and room for both decorated documents
are setup requirements. These checks do not substitute for server execution.

Six baseline reads require both complete roles, both original policy names and
exact decoded texts, an empty peer policy collection and the existing session's
complete GetRole result. Fields include immutable ID, account/path-bound ARN,
Path, date, trust text, Description, duration and absent unsupported fields.
GetRolePolicy proves the independently proposed fixed name document-input absent
before ownership. No discovered name becomes a mutation or cleanup target.

Three temporary policies are put, fully listed/read and deleted sequentially
under that single name, restoring the original baseline between documents:

| Document | Public assertion |
| --- | --- |
| Original allowance with optional Id, outer tab/CR/LF/space, literal `~`, DEL, U+0080, `é`, U+00FF and `<>&` | Exact submitted text survives URL-encoded XML/SDK decoding; both roles/trusts, originals and session access survive |
| Original allowance with ASCII JSON escapes for U+0100 and an emoji in Id | Escaped Unicode is admitted input text, distinct from literal raw characters |
| First document padded with spaces to exactly 131,072 characters | Accepted model maximum and exact retrieval; 131,075 UTF-8 bytes distinguish characters from bytes |

Id is supported non-executable metadata; every copy preserves the existing
allowance. Known originals plus one small decorated copy remain within the
approved 10,240 non-whitespace role-policy quota. Whitespace does not consume
that quota; no aggregate quota-edge claim is added. Requests and encoded
successful responses fit the existing 1-MiB transport/harness limits.

Each temporary inventory contains exactly document-input/read/second in sorted
order and all three exact texts. Seven preservation reads follow Put. Delete
must succeed, Get must return NoSuchEntity, and six original reads must pass
before continuing. After initial absence, cleanup is registered before the
first write. Its fresh twenty-second background deadline deletes only the
fixed owned name, accepts success/NoSuchEntity, proves absence and checks all
six original reads. Failed delete/absence cannot suppress final verification.
Successful cleanup cannot hide lost responses, cancellation or corrupt state.
Originals and unexpected policies are never repair targets.

Passing execution makes 63 SDK calls: six initial reads, one absence, three
sixteen-call put/seven-read/delete/absence/six-read lifecycles, then two cleanup
calls and six final reads. Three policies are allocated sequentially, at most
three reader policies live, and no role/user/key/session is created. Primary
SDK responses use the existing success-envelope guard. SDK error checks retain
the documented header-precedence/message-fallback limits.

## Twenty-eight signed rejections

After restoration, seven independently prepared documents target original read
and proposed document-input under bootstrap and the actual issued session:

- One-character scalar `0`: admitted character/length input, invalid grammar.
- VT, U+001F or NUL before the original document: disallowed raw controls.
- Otherwise valid JSON with literal U+0100 or emoji Id: above the raw range,
  unlike the successful ASCII escaped form.
- Original JSON padded to 131,073 ASCII characters: adjacent model overflow,
  without increasing aggregate non-whitespace quota.

Fourteen bootstrap requests require MalformedPolicyDocument/400. Fourteen
session requests require AccessDenied/403: this session cannot manage inline
policies and local authorization precedes parsing. Its actual token is forwarded
on every signed control and session preservation read. Rejected replacement
must preserve original read text/access; rejected creation leaves no new policy.

The shared executor makes 208 calls: six initial reads, 28 signed POSTs each
followed by six complete preservation reads, and fresh twenty-second six-read
final verification. It checks IAM Version 2010-05-08, exact status, namespace,
Sender/code, bounded nonempty message and correlated XML/header request ID.
No successful mutation is expected and no repair is attempted. The outer local
workflow owns fixture/process teardown; hidden state is not inspected here.

## Independent evidence and remaining acceptance

The composed batch adds 271 calls inside existing session-current-policy-allow
and encoded-role-policy-roundtrip cases. Ordered 161 primary SDK / 180 combined
report entries stay unchanged. Documents, credentials, raw responses and private
audit captures remain in memory; reports contain boolean metadata.

`TestRolePolicyDocumentLifecycleSDKSequenceAndCleanup` supplies an independent
63-request oracle with separately constructed documents, actual signing/token
forwarding, complete SDK decoding and the character/byte maximum distinction.
It corrupts role/trust/document fields, optional fields, collections/markers,
absence, cleanup and restored state. Every-request lost responses and
post-ownership cancellation require fresh bounded cleanup. A lost committed
write followed by successful deletion still fails; preexisting names cannot be
owned/deleted. Failed cleanup reads also retain the fresh context marker.

`TestRolePolicyDocumentRejectionsWireAndPreservation` supplies a separate
seven-document/two-target/two-caller inventory and exact 208-call plan. Each
control has accepted-input, wrong-code/status/namespace/ID, lost/canceled-response
and six preservation-corruption regressions. Complete role/trust/default-field
corruptions cover every baseline, post-control and final inventory/session read.
Preflight rejects invalid clients, inventories, signers/tokens, owned-name
collisions and invalid/overlarge original setup before transport. Earlier
required/RoleName/policy-name plans retain 124/698/292 calls; their generic
wrong-code fixture now remains distinct from every batch's expected code.
Earlier user lifecycle and 28-control document inventories remain unchanged.

```sh
sh tools/go.sh test ./internal/probe -run '^(TestRolePolicyDocument|TestUserPolicyDocument)' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client executions each pass 180/180 against
merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with exact ordered case
IDs/names matching the preceding user-document batch. Public restoration,
audit pairing/redaction, shutdown and protected fixture cleanup pass. Foundation
and full local Go quality pass, including ordinary/race scripted regressions,
security analysis, bounded existing fuzzing and BSD cross-builds. The ordinary
probe is restored afterward. The PR records the exact Conformance head and
required full local CI. Trust-document boundaries, aggregate quota edges,
broader grammar/input combinations, session inputs and cursor interleavings
remain open. Historical native/fuzz evidence retains its original source pair;
final CLI/native/fuzz/artifact acceptance stays separate. AWS reference and
dedicated AMD64 performance remain deferred. This does not close M1 or claim
C1/C2 equivalence.

The [creation trust-document follow-up](create-role-trust-document-contract.md)
reuses the same documents for CreateRole with complete defaults, distinct IDs,
empty temporary policies and fourteen signed rejection controls. Trust replacement,
quota edges and broader combinations remain open; this inline helper's request
inventories are unchanged.

The [aggregate quota follow-up](role-policy-quota-contract.md) now runs after
these unchanged 63/208-call helpers. It adds 120 bounded calls for the 10,240
aggregate edge, replacement accounting, whitespace and capacity reclamation,
with complete role/policy/session preservation and fresh scoped cleanup. The
combined wrapper adds 391 calls; earlier standalone helper inventories remain
unchanged. Its PR uses the merged focused verification policy.

## Grammar follow-up

The [role policy-grammar helper](role-policy-grammar-contract.md) adds a separate
327-call plan after document/quota/count checks, with five admitted forms and
seventeen malformed replacements under two callers. It isolates the local
64/65-statement boundary from aggregate size and requires exact public state and
usable session preservation. Fresh cleanup owns one proven-absent fixed name.
Earlier helper plans and historical evidence retain their original bounds/sources.
