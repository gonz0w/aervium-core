# Role creation trust-document inputs

The later [creation quota follow-up](create-trust-quota-contract.md) adds an
independent 100-call check after the unchanged 66/127-call plans below, making
293 calls inside the existing report cases. It checks below/exact-limit creation,
whitespace, adjacent overflow and duplicate-name ordering with complete state
preservation and bounded cleanup. Focused local/CI validation follows the merged
verification policy; historical evidence below retains its original source pair.

The later [creation grammar follow-up](create-trust-grammar-contract.md) adds
532 calls after those unchanged plans: five admitted creation/deletion cycles
and 54 signed malformed controls, with full state preservation and bounded
cleanup. Creation document/quota/grammar coverage now totals 825 calls. Shared
fixture generation stays unchanged; independent authorization decisions remain
separate and historical evidence below retains its original source pair.

Approved scope: IAM-ROLE-001, STS-TRUST-001, STS-SESSION-001 and M1-QUERY-001
in the M1 operation contract and TDD. This advances the
[supported-input audit](M1-input-coverage-audit-2026-10-05.md) after the merged
role inline-document batch. No Core behavior, API or dependency change.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
uses policyDocumentType for CreateRole.AssumeRolePolicyDocument: 1–131,072
characters, admitting tab, LF, CR and U+0020–U+00FF. The verified model SHA256 is
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
Earlier omission/explicit-empty coverage remains unchanged. Model admission,
trust grammar and the approved 2,048 non-whitespace trust quota are separate
checks; this batch adds character/length checks without quota-edge acceptance.
Local error/authorization ordering is not an AWS reference observation.

## Three successful creations

`checkCreateRoleTrustLifecycle` receives the independently known two roles,
original read/second policies and reader trust text. Preflight requires sorted
original policy names, two roles, no case-insensitive collision with the fixed
proposed name _trust-document and exact agreement between the supplied trust
and the known reader's decoded trust. The shared `policyDocuments` generator
requires a UTF-8 JSON object beginning with `{`, no existing Id and sufficient
room for both decorated forms. These are setup requirements, not server grammar
claims. The renamed shared generator preserves the earlier user/role documents.

Six baseline reads require both complete known roles, the reader's exact two
policy names/documents, the peer's empty policy inventory and the existing
session's complete GetRole result. GetRole independently proves _trust-document
absent before ownership. Cleanup is registered before the first creation.

The helper creates, gets, fully lists and deletes three roles sequentially under
that one name, copying the existing trusted principal:

| Trust document | Public assertion |
| --- | --- |
| Original trust with optional Id, outer tab/CR/LF/space, literal `~`, DEL, U+0080, `é`, U+00FF and `<>&` | Exact submitted text survives encoded XML/SDK retrieval |
| Original trust with ASCII JSON escapes for U+0100 and emoji Id | Escaped Unicode is admitted raw input, unlike literal above-range characters |
| First document padded with spaces to exactly 131,072 characters | Accepted model maximum and exact retrieval; 131,075 UTF-8 bytes distinguish characters from bytes |

Every CreateRole response must have the fixed name, account-bound ARN, default
Path `/`, duration 3,600, omitted Description, valid UTC date and no unsupported
fields. Its nonempty ID must differ from both originals and every preceding
creation. GetRole must match the complete creation response; ListRolePolicies
must be completely empty. The six-read preservation helper accepts an explicitly
supplied three-role inventory while retaining all original policy/session reads.
The complete list must contain exactly the temporary role and both originals
in sorted order, with every known field/trust unchanged.

Delete must succeed, Get must return NoSuchEntity, and all six original reads
must pass before recreation. Fresh twenty-second background cleanup deletes
only the fixed owned name, accepts success/NoSuchEntity, proves absence and
performs the six original reads even after deletion/absence failure. Successful
cleanup cannot hide lost responses, cancellation or corruption. No returned or
unknown name becomes a cleanup target; originals are never repaired.

Passing execution makes 66 SDK calls: six initial reads, one absence, three
seventeen-call create/get/empty-policy/six-read/delete/absence/six-read lifecycles,
then two cleanup calls and six final reads. Three roles are allocated sequentially,
at most three roles live, with no user, key, policy or session allocation. The
small decorated trust remains within the approved non-whitespace quota;
whitespace padding does not consume it. Requests and encoded successful responses
fit the existing 1-MiB limits. The existing success-envelope guard applies;
SDK NoSuchEntity retains the documented header-precedence/message-fallback limits.

## Fourteen signed rejections

`checkCreateRoleTrustRejections` starts from the restored six-read baseline,
proves the same proposed role absent and registers fixed-name cleanup before
requests. Seven independently prepared documents are sent under bootstrap and
the actual issued session:

- One-character scalar `0`: admitted length/character input, invalid trust grammar.
- VT, U+001F or NUL before original trust: disallowed raw controls.
- Otherwise valid trust JSON with literal U+0100 or emoji Id: above the raw range.
- Original trust padded to 131,073 ASCII characters: adjacent model overflow
  without increasing non-whitespace quota.

Seven bootstrap requests require MalformedPolicyDocument/400; seven session
requests require AccessDenied/403. The session cannot create roles and local
authorization precedes trust parsing. Each signed POST forwards its actual token,
uses IAM Version 2010-05-08 and the guarded loopback client, and requires exact
status, IAM namespace, Sender/code, bounded nonempty message and correlated
XML/header request ID. No successful allocation is expected.

Every response is followed by explicit proposed-role absence and the six full
original preservation reads. Fixed-name ownership covers a faulty allocation
or a lost rejected-write response; fresh bounded cleanup still attempts deletion,
proves absence and checks originals. Passing execution makes 127 calls: seven
initial reads, fourteen eight-call request/absence/six-read controls, and eight
cleanup/final calls. It never adopts a discovered resource for deletion or
repairs original/unknown state. Isolated process teardown remains the outer gate.

## Independent evidence and remaining acceptance

The composed batch adds 193 calls inside existing session-current-policy-allow
and encoded-role-policy-roundtrip cases. Ordered 161 SDK / 180 combined reports
remain unchanged. Documents, credentials, raw responses and private audit captures
remain in memory; reports publish boolean metadata.

Independent 66/127-request fixtures construct all documents and role inventories
separately, use actual signing/SDK decoding and require exact forms, caller scopes,
token forwarding, defaults, unique recreated IDs, all original fields/policies,
temporary empty inventory and restoration. Every-request loss and post-ownership
cancellation require fresh bounded cleanup. Lost committed creation, preexisting
names, persistent allocations, denied cleanup, field/list/marker corruption and
all fourteen accepted-input/code/status/namespace/ID/message corruptions fail.
Earlier user/role document and required/name request inventories remain unchanged.
Preflight tests isolate invalid source-copy and generator setup failures before
transport. They include the escaped-form room boundary as well as the padded
maximum, invalid UTF-8/JSON, existing Id, inventories, clients and signers/tokens.

```sh
sh tools/go.sh test ./internal/probe -run '^TestCreateRoleTrust' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client local workflows each pass 180/180
against merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with exact
ordered case IDs/names matching the preceding role inline-document batch.
Restoration, audit pairing/redaction, process shutdown and protected fixture
cleanup pass. Foundation and full local Go quality pass, including ordinary/race
scripted regressions, security analysis, bounded existing fuzzing and FreeBSD
amd64/arm64 plus OpenBSD amd64 cross-builds. The ordinary probe is restored
afterward. The PR records the exact signed Conformance head and required local CI.
UpdateAssumeRolePolicy document boundaries, trust quota edges, broader grammar,
session inputs, cursor interleavings and final field traceability remain open.
Historical native/fuzz evidence retains its original source pair; final
CLI/native/fuzz/artifact acceptance stays separate. AWS reference and dedicated
AMD64 performance remain deferred. This does not close M1 or claim C1/C2.
