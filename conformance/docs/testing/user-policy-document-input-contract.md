# User inline-policy document inputs

Approved scope: IAM-USER-001, IAM-KEY-001, IAM-POLICY-001/002,
STS-IDENTITY-001 and M1-QUERY-001 in the M1 operation contract and TDD.
This advances the [supported-input audit](M1-input-coverage-audit-2026-10-05.md)
after the merged user-policy name batch. No Core behavior, API, dependency or
report-schema change.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
uses policyDocumentType for PutUserPolicy's PolicyDocument: 1–131,072 characters,
with tab, LF, CR and U+0020–U+00FF admitted. Its verified SHA256 is
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
Required omission/explicit-empty coverage remains in the earlier helper.
Model admission alone does not satisfy the approved JSON policy grammar or
aggregate policy quota. This batch distinguishes those checks locally;
deferred normalized AWS error ordering is not claimed.

## Three positive documents

`checkUserPolicyDocumentLifecycle` uses the same complete public user/key
baseline as the [name-boundary helper](user-policy-name-boundary-contract.md).
The caller supplies the independently known original read policy. Preflight
requires valid UTF-8 JSON object text beginning with `{`, no existing Id,
and sufficient character room for the optional metadata. This is setup checking,
not a replacement for public server execution.

Two snapshots capture only the known bootstrap-admin document and bootstrap key
date. Ten baseline reads require both complete known users, two Active probe
keys, the bootstrap key, exact original read/bootstrap-admin names/documents,
omitted-name user GetUser and both probe-key STS identities. GetUserPolicy must
prove the fixed proposed name document-input absent before ownership and writes.
No discovered resource name becomes a mutation or cleanup target.

The helper puts, fully lists/reads and deletes three policies sequentially under
that one name, restoring the original baseline between lifecycles:

| Document | Public assertion |
| --- | --- |
| Original allowance with optional Id, outer tab/CR/LF/space, literal `~`, DEL, U+0080, `é`, U+00FF and `<>&` | Exact submitted text survives URL-encoded XML and SDK decoding; every original key, policy and authorization remains usable |
| Original allowance with ASCII JSON escapes for U+0100 and an emoji in optional Id | Escaped Unicode is admitted input text; raw document character constraints do not constrain decoded metadata identically |
| First document padded with spaces to exactly 131,072 characters | Accepted model maximum and exact retrieval; its 131,075 UTF-8 bytes distinguish characters from bytes |

Id is supported non-executable metadata. All three documents copy the original
allowance without broadening permissions. Whitespace does not consume aggregate
non-whitespace policy quota; the known original plus its small decorated copy
remain within the approved user-policy quota. No quota-limit acceptance claim
is added. POST bodies and encoded successful responses stay below the existing
1-MiB transport/harness limits. Each complete temporary inventory is exactly
document-input/read in sorted order, with both exact decoded texts.

Delete must succeed, subsequent Get must return modeled NoSuchEntity, and all
ten original reads must pass before the next document. Only after initial absence
is proven is cleanup registered. It uses a fresh twenty-second background deadline,
deletes only the fixed owned name, accepts success or NoSuchEntity, proves absence
and checks the complete original baseline. Failed delete/absence cannot suppress
final verification. Failed cleanup forces failure; successful cleanup cannot hide
an earlier lost response, cancellation or corrupt state. Originals and unknown
policies are never repair targets.

Passing lifecycle execution makes 97 SDK calls: two snapshots, ten initial reads,
one absence read, three twenty-four-call put/eleven-read/delete/absence/ten-read
lifecycles, and two cleanup/absence calls plus ten final reads. It creates three
temporary policies sequentially, at most two probe policies live, and no
user/key/role/session. Primary SDK responses pass the existing success-envelope
guard. SDK NoSuchEntity retains the recorded header-precedence/message-fallback
limits; raw error checks remain separate below.

## Twenty-eight signed rejections

`checkUserPolicyDocumentRejections` runs after restoration. Seven independently
prepared documents target both existing read and absent document-input under
bootstrap and the first existing probe key:

- One-character JSON scalar `0`: admitted length/pattern, invalid policy grammar.
- VT, U+001F or NUL before the original document: disallowed raw controls.
- Otherwise valid JSON with literal U+0100 or an emoji in Id: characters above
  the raw document range; these differ from the successful escaped form.
- Otherwise valid original JSON padded to 131,073 ASCII characters: adjacent
  model overflow without an aggregate non-whitespace quota increase.

All fourteen bootstrap requests require MalformedPolicyDocument/400. The fourteen
ordinary-user requests require AccessDenied/403 because this user's policy cannot
manage inline policies and developer authorization precedes parsing. This is a
local ordering assertion, not an AWS reference observation. Rejected replacement
must preserve read's exact text and allowance; rejected creation must leave no
additional public policy. No successful mutation/allocation is expected.

Each raw Query POST uses explicit pinned signing, IAM Version 2010-05-08 and the
existing guarded loopback client. Exact status, IAM namespace, Sender/code,
bounded nonempty message and correlated XML/header request ID must pass. Ten
complete public reads follow every response, with two initial snapshots, ten
initial reads and fresh twenty-second ten-read final verification. The shared
executor adds 330 calls, preserving earlier request inventories and bounds.
It never repairs originals or unexpected allocations; the outer workflow owns
public fixture/process teardown. Public reads do not inspect hidden state.

## Independent evidence and remaining acceptance

The composed batch adds 427 calls inside existing omitted-name-second-key-rotation,
two-key-limit and delete-conflict cases. Ordered 161 primary SDK / 180 combined
reports stay unchanged. Documents, credentials, raw responses and private audit
capture remain in memory; reports contain boolean metadata.

`TestUserPolicyDocumentLifecycleSDKSequenceAndCleanup` supplies an independent
97-request oracle through actual IAM/STS signing and SDK decoding, independent
document construction and the three-byte UTF-8/character difference at the model
maximum. It corrupts document/user/key/identity fields, lists/markers, absence,
cleanup and restored state. Every-request lost responses and post-ownership
cancellation require fresh bounded cleanup; a lost committed write followed by
successful deletion still fails. Preexisting policy targets cannot be deleted.

`TestUserPolicyDocumentRejectionsWireAndPreservation` adds an independent seven-
document/two-target/two-caller inventory with the exact 330-call plan. Every
control has accepted-input, wrong-code/status/namespace/ID, lost-response,
cancellation and all ten preservation-corruption regressions. Initial/final
state and error-message correlation checks remain. Fresh-context markers cover
failed final reads. Preflight rejects invalid clients, key inventories, malformed
original setup, existing Id and insufficient model-length room before transport.
Earlier shared fixtures retain their original parameter/call inventories; generic
wrong-code fixtures now use a code distinct from every batch's expected result.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestUserPolicyDocument' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client executions each pass 180/180 against
merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with exact ordered
case IDs/names matching the prior user-policy name batch. Public restoration,
private audit pairing/redaction, shutdown and protected fixture cleanup pass.
Foundation and full local Go quality pass, including ordinary/race scripted
regressions, security analysis, bounded existing fuzzing and BSD cross-builds.
Preflight guards also pass focused race regressions. The ordinary probe is
restored afterward. The PR records the exact Conformance head
and required full local CI. Role/trust documents,
aggregate quota edges, broader grammar/input combinations, session inputs and
cursor interleavings remain open. Historical native/fuzz evidence retains its
original source pair; final CLI/native/fuzz/artifact acceptance stays separate.
AWS reference and dedicated AMD64 performance remain deferred. This does not
close M1 or claim C1/C2 equivalence.

## Grammar follow-up

The [user policy-grammar helper](user-policy-grammar-contract.md) adds a separate
457-call plan after document/quota/count checks: four admitted forms and sixteen
malformed replacements under two callers. Every candidate fits the user aggregate
quota, while complete users/keys/policies and both identities survive. Fresh
cleanup owns only one proven-absent fixed name and verifies original public state.
Earlier helper bounds and historical source/evidence pairs stay unchanged.
