# Role-name reference boundaries

Approved scope: IAM-ROLE-001, IAM-POLICY-001, IAM-POLICY-002, STS-SESSION-001
and M1-QUERY-001 in the M1 operation contract and TDD. This follows the merged
[role creation/path batch](role-create-path-boundary-contract.md), completing
the remaining scoped RoleName operations' model-boundary controls. It changes
no Core behavior, API scope or dependency.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
has verified SHA256
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
All scoped RoleName inputs use `roleNameType`: 1–64 ASCII letters/digits and
`_+=,.@-`. Creation and successful complete-field one/64-name reads/deletion
retain their existing separate coverage.

## Ninety-eight signed controls

`checkRoleNameBounds` covers GetRole, DeleteRole, UpdateAssumeRolePolicy,
PutRolePolicy, GetRolePolicy, ListRolePolicies and DeleteRolePolicy. Each runs
seven explicit RoleName values under both the bootstrap administrator and the
existing issued session:

| Input | Bootstrap | Session |
| --- | --- | --- |
| Absent `_` (length 1) | NoSuchEntity / 404 | AccessDenied / 403 |
| Absent 64-character name containing every allowed punctuation character | NoSuchEntity / 404 | AccessDenied / 403 |
| 65 characters, explicit empty, space, `!`, non-ASCII `é` | ValidationError / 400 | ValidationError / 400 |

The complete two-role inventory proves the admitted targets absent; guards also
reject either target already present, including case variants. These requests
exercise admitted name syntax followed by authorization/lookup. The session
has GetRole permission on the original role's exact ARN and no permission on
the absent resources. Otherwise valid known policy names/text and URL-decoded
original trust text are supplied where required. This is a local developer
contract; authorization/error ordering is subject to the deferred AWS reference
gate and is not claimed as live AWS equivalence.

Each form POST reaches the transport through the pinned signer with explicit
credentials, actual session-token forwarding when applicable, IAM Version
2010-05-08 and configured region/service. Responses require exact HTTP status
and complete Query error XML: IAM namespace, Sender/code, bounded nonempty
message and correlated header/XML request ID. Local SDK validation cannot count
as server execution. No credentials, documents or raw responses are reported.

## Preservation and bounded verification

Both this helper and the required-role-policy helper use `checkRoleRejections`.
The earlier helper retains its exact sixteen requests and 124-call inventory.
Six public reads establish the baseline and repeat after every response:

1. Full ordered ListRoles, MaxItems 1000, must contain exactly both originals,
   including IDs, dates, ARN/path, trust text, duration and optional Description;
   no marker or truncation is accepted.
2. Original role ListRolePolicies must return exactly both known ordered names.
3. GetRolePolicy for each must preserve exact role/name and decoded submitted
   text, with distinct texts in the independent fixture.
4. Peer ListRolePolicies, MaxItems 1000, must remain empty and untruncated.
5. Session GetRole must remain authorized and return all original role fields.

An independent final verification repeats those six reads with a fresh
20-second background deadline after failure, lost response or cancellation.
It stops at the first failed assertion, marks failure and never repairs an
original or unknown resource. Passing execution adds exactly 698 calls:
six initial reads, 98 controls each followed by six reads, then six final reads.
There is no successful mutation, resource/session allocation or cleanup write.
Public reads cannot inspect private allocation or other hidden state.

The helper joins the required-role-policy checks inside existing
`session-current-policy-allow` and `encoded-role-policy-roundtrip` cases.
Original positive controls and the ordered 161 SDK / 180 combined cases and
report schemas remain unchanged. Outer public finalizers and disposable-process
teardown retain resource/fixture ownership; teardown cannot erase a failed check.

## Independent regression and acceptance

`TestRoleNameBoundsWireAndPreservation` extends the shared scripted SDK fixture
with an independent seven-operation/parameter/698-request oracle. Actual pinned
SDK serialization/decoding/signing validates baseline and preservation reads.
Checks require exact raw forms, POST content type, endpoint, Action/Version,
caller, IAM signing scope and real synthetic session token forwarding. Every
control has accepted-input, wrong-code, lost-response and cancellation cases.
Each of the six preservation assertions is corrupted after every response and
at initial/final verification. Additional regressions alter role name/ARN/path/
date/trust/duration/Description on both inventory and session reads. Error
namespace/message/request-ID corruption fails. Final requests must use the
fresh bounded context. Baseline guards reject present targets, invalid trust,
missing originals and invalid caller metadata before transport execution.

```sh
sh tools/go.sh test -race ./internal/probe \
  -run '^(TestRequiredRolePolicyInputsWireAndPreservation|TestRoleNameBounds.*)$' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Ordinary and freshly race-built Core/client execution each pass 180/180 against
merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`. Exact ordered case IDs/
names match the prior role creation/path batch. Public preservation, private
audit pairing/redaction, shutdown and protected fixture cleanup pass. Foundation
and full local Go quality pass, including ordinary/race scripted regressions,
security tools, bounded existing fuzz targets and BSD cross-builds. The guard
fixture's explicit endpoint/credential configuration also passes its focused
race regression. The ordinary probe is restored afterward. Exact Conformance
head and required CI are recorded in the PR.
Policy/document/session inputs, cursor interleavings, CLI artifact/workflow and
final native/fuzz/artifact gates remain open. Historical native/fuzz records
retain their original sources. AWS reference and dedicated AMD64 performance
remain deferred; this does not close M1 or C1/C2.

The [role policy-name follow-up](role-policy-name-boundary-contract.md) adds its
separate positive lifecycles and forty controls, reusing the preservation reads
without changing this helper's exact 98-control/698-call inventory.
