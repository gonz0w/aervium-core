# Role defaults and role/session input boundaries

Approved scope: IAM-ROLE-001, STS-SESSION-001, IAM-ID-001 and M1-QUERY-001 in the
[Core M1 contract](https://github.com/gonz0w/aervium-core/blob/be0ad5326dc224b24007ce1f2c4879dba59177a3/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD sections 5 and 7. This implements the role/default/upper-limit portion of
the [supported-input audit](M1-input-coverage-audit-2026-10-05.md), following the
maintainer-merged key-list batch in [Conformance #55](https://github.com/gonz0w/aervium-conformance/pull/55).
No product surface or dependency changes are made.

## Public assertions

The existing peer-role creation now supplies MaxSessionDuration 3600 explicitly,
retaining its known path and explicitly empty Description. It establishes the
accepted explicit lower role-duration bound. `checkRoleBoundaries` then uses one
run-prefixed temporary name, two sequential role allocations and one temporary
session. Only the two original known roles may be present at the start. The
passing helper makes exactly 34 requests:

| Calls | Input / required result |
| --- | --- |
| 1–2 | Complete account-wide ListRoles MaxItems 1000 matches both known roles in order; temporary GetRole returns NoSuchEntity/404 before any write |
| 3–6 | CreateRole omits Path, Description and MaxSessionDuration; complete Role requires /, absent Description, 3600 duration, submitted trust/account ARN and a new immutable ID. GetRole preserves all fields; delete then GetRole proves absence |
| 7–24 | Six CreateRole rejections: MaxSessionDuration 3599 and 43201; Description with 1001 Latin-1 characters or a character outside the allowed pattern; explicitly empty or unterminated Path. Every rejection must decode ValidationError/400, then GetRole must prove absence and a complete ListRoles must preserve both original roles |
| 25–26 | Recreate the temporary name with omitted Path, Description of exactly 1000 `é` characters and MaxSessionDuration 43200. Complete creation/read fields must retain the exact text (2000 UTF-8 bytes), root path, duration, submitted trust and a fresh ID distinct from deleted/known roles |
| 27–28 | Existing authenticated user tries AssumeRole DurationSeconds 43201. ValidationError/400 is required, then a public role read preserves every known field and submitted trust |
| 29–30 | AssumeRole DurationSeconds 43200 returns complete credentials, known role/session/account relationships, zero PackedPolicySize, absent unsupported fields and UTC expiration within the observed call interval plus 12 hours. The returned credentials/token must authenticate GetCallerIdentity with the independent expected identity |
| 31–34 | Delete the temporary role; prove its absence and restore the complete original inventory, then require the issued session to reject GetCallerIdentity with UnrecognizedClientException/403 |

No client-side validation error can satisfy a negative case: the shared predicate
requires the pinned SDK's HTTP response wrapper, developer code/status and
request-ID metadata. Independent scripted tests require these boundary values
to reach the HTTP transport, including the explicit empty Path. Full request
parameter inventories distinguish omission from supplied empty/default values.

The helper is conjoined into `default-role-fields` (IAM-ROLE-001) and
`modeled-session-credentials` (STS-SESSION-001). Both retain their original
assertions; the latter still checks the original main-role issuance as well.
Existing IDs, names, order and report schema remain unchanged: 161 primary SDK
cases and 180 combined SDK/operator/private-audit cases. Passing execution adds
34 calls, two role allocations sequentially (at most three live roles), and one
session. The eight original primary issuance calls remain; the helper adds a
ninth issuance. Generated values and credentials remain in memory only.

## Ownership, failure and cleanup

Prove the complete known baseline and proposed-name absence before registering
cleanup or attempting a write. Never delete a preexisting name. Register the
finalizer before the first CreateRole so lost/malformed write responses still
leave an owned target to remove. The same name remains owned across deletion,
negative creation attempts and recreation; no unknown result drives cleanup.

The finalizer uses a fresh background context with a 20-second deadline. It
attempts deletion (NoSuchEntity is allowed during finalization), verifies absence,
requires every original role field to match, and checks issued-session rejection
when usable credentials were received. Cleanup failure makes the helper false;
cleanup success cannot turn a failed original assertion into success. Public
workflow/process finalizers still run afterward. No credentials or raw responses
are retained in reports, failure labels or published evidence.

`TestRoleBoundarySDKSequenceAndCleanup` supplies independent Query XML responses
through the pinned official SDK. It verifies omitted optional parameters, Unicode
text, all six negative requests, exact duration values, IAM/STS versions, the
bootstrap/user/issued-session signer and the actual issued token. Regressions
corrupt baseline/default/maximum fields, IDs, negative codes/statuses, rejected
allocation and inventory preservation, expiration duration/UTC, usable identity,
revocation and final restoration. Lost default/max creation, lost issuance and
caller cancellation at public reads require bounded finalization using an
uncanceled context. A preexisting name is rejected without a delete request.

```sh
sh tools/go.sh test -race ./internal/probe \
  -run '^TestRoleBoundarySDKSequenceAndCleanup$' -count=1
make check lint test secrets go-quality
python3 tools/run-local-probe.py --roles --diagnostics \
  --server /absolute/reviewed/aervium-dev
```

Local validation against reviewed Core
`be0ad5326dc224b24007ce1f2c4879dba59177a3` passes all 180 combined cases with
both ordinary and race-built Core/client binaries. Ordered case IDs/names match
the reviewed key-list batch. Audit redaction/pairing, public cleanup, process
shutdown and protected fixture removal pass. Foundation and full Go quality
checks (including bounded fuzzing and BSD cross-builds) pass as well.

## Acceptance boundaries

This verifies developer default/admission/output behavior, not live AWS
normalization or a 12-hour wall-clock expiry experiment. Invalid issuance hidden
allocations remain an operator-counter/component gate; a preserved role read
cannot inspect private session state. The
[required-input follow-up](required-role-input-contract.md) covers omitted/empty
required fields for five role/session operations. Role-policy/user/key required
inputs, remaining path/description/name boundaries and supported combinations
remain in the audit backlog. The helper requires its isolated two-role baseline
and does not claim concurrent-write atomicity or cleanup of resources created by others.

The [role creation/path follow-up](role-create-path-boundary-contract.md) covers
one/64-character creation, root/512-character paths, five positive ListRoles
prefixes and twenty rejected name/path/prefix controls with complete preservation
and independent fixed-name cleanup. It leaves this helper's 34-call inventory
and session controls unchanged. The [role-name reference follow-up](role-name-reference-boundary-contract.md)
covers the seven remaining RoleName operations; policy/session inputs and broader
combinations remain separate.

Historical native/fuzz records retain their exact candidates. Batch the next
full local BSD SDK/operator and extended fuzz checkpoint after meaningful code
changes/candidate selection. CLI artifact review/workflows, separately authorized
AWS reference, release artifacts and final-candidate gates remain open. AWS
reference and dedicated AMD64 performance remain deferred; no M1/C1/C2 claim,
CLI execution, AWS calls or infrastructure provisioning is implied.
