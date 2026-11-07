# Role creation and path boundaries

Approved scope: IAM-ROLE-001, IAM-ID-001, IAM-PAGE-001 and M1-QUERY-001 in the
M1 operation contract and TDD. This is the role counterpart of the merged user
creation/path batch, supplementing the existing role defaults/duration checks.
It changes no Core behavior, supported operation or dependency.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
has verified SHA256
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
Every scoped RoleName input uses `roleNameType`: 1–64 ASCII letters/digits and
`_+=,.@-`. This helper covers creation, complete get/list fields and deletion;
the [role-name reference follow-up](role-name-reference-boundary-contract.md)
covers boundary requests on the seven other role operations.
Path accepts `/` or slash-delimited printable ASCII through `~`, up to 512
characters. PathPrefix accepts a leading slash followed by ASCII through DEL,
up to 512, without requiring a closing slash. Omitted Path defaults to `/`.

## Positive controls and twenty rejections

`checkRoleCreateBounds` runs after the two original roles and before the primary
role-session issuance. It first requires their complete ordered inventory and
proves two independently proposed names absent. It creates `_` with omitted
Path, verifies complete creation/get/list fields, deletes it and verifies absence
and the original inventory. Repeating with explicit `/` requires a fresh ID.
Both calls supply the independently submitted valid trust document, omit
Description/MaxSessionDuration, and require exact returned trust text, absent
Description and duration 3600 alongside the other complete fields.

Five creation-name rejections cover empty, 65 characters, space, disallowed
punctuation and non-ASCII. Eight Path rejections use the now-absent `_`: empty,
missing leading slash, missing closing slash, space, control byte, DEL,
non-ASCII and 513 characters. Every rejected creation must preserve both known
roles and their complete trust/description/duration fields; path rejections must
also leave `_` absent. Otherwise valid trust is supplied on every request.

The second proposed name is 64 characters and contains every allowed punctuation
character. Creation uses a 512-character path with `!`, `~`, `+`, comma,
ampersand, angle brackets and quotes. Complete path/ARN, submitted encoded trust,
default duration and Description omission must survive Query escaping and SDK
decoding. Its ID differs from both original roles and both deleted `_` roles.
Uppercase GetRole preserves display case and all known fields. A sorted list
contains exactly the three expected roles.

Five successful ListRoles prefixes are `/`, the exact 512-character path, its
511-character prefix without the final slash, an absent 512-character prefix
and a prefix containing DEL. Results must be respectively all three roles,
the maximum role, the maximum role, empty and empty, with complete fields and
no truncation/marker. Seven prefix rejections cover empty, missing leading slash,
space, control byte, valid UTF-8 U+0080 immediately above DEL, non-ASCII and 513
characters. Each preserves the complete three-role inventory.

All calls use the pinned official SDK with explicit bootstrap credentials,
endpoint/region and guarded transport. Rejections require the established API/
HTTP wrappers, exact developer code/status, bounded message and valid correlated
SDK/header request ID. SDK header-precedence/message-fallback limits still
apply; independent full raw error-envelope validation remains a separate gate.
These local expectations do not claim deferred live AWS equivalence.

## Ownership, cleanup and independent regressions

Cleanup is registered before the first write, after proving both proposed names
absent. A fresh twenty-second context deletes only those names, accepts already-
absent NoSuchEntity, verifies each absent and requires the complete original
inventory. Every failed cleanup marks the helper false; cleanup cannot hide a
failed earlier control. No original or unknown returned name becomes a write or
cleanup target. Unexpected malformed-name allocation requires failure and the
existing disposable process teardown, not repair of an unknown object.

Passing execution makes 76 SDK calls: three initial inventory/absence reads,
twelve one-character creation/get/list/delete/absence/restoration calls, ten
name rejection/preservation calls, twenty-four path rejection/absence/preservation
calls, three maximum-role creation/get/list calls, five positive prefix calls,
fourteen prefix rejection/preservation calls and five final cleanup calls.
Three temporary roles are allocated sequentially, with at most three live roles.
No users, keys, inline policies or sessions are allocated. Existing default-role,
first-role-page and modeled-session-credentials cases include the result;
ordered 161 SDK / 180 combined cases and schemas remain unchanged. The older
34-call role/default/duration helper retains its own requests and ownership.

`TestRoleCreateBoundsSDKSequenceAndCleanup` supplies an independent exact
76-request oracle and manually specified filtered results through actual pinned
SDK serialization/decoding/signing. Escaped synthetic XML contains differentiated
original descriptions/durations and exact trust text. Tests check omitted optional
fields, required trust forwarding, lengths/characters, uppercase lookup, scope,
versions/endpoints and absence of tokens. Regressions corrupt generated/known
IDs, name/path/date, trust text, duration, descriptions, reads/inventories, final
markers and SDK error metadata; accepted invalid inputs and unexpected
allocations must fail. Lost responses/cancellation at every post-ownership
control require only fresh bounded fixed-name cleanup. Preexisting names stop
before writes/cleanup. Persistent roles, failed cleanup and altered restored
originals must fail. No Core imports, private state or sockets are used.

Ordinary and freshly race-built Core/client execution each pass 180/180 against
merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with unchanged ordered
IDs/names versus the user creation/path batch. Public restoration, private audit
pairing/redaction, shutdown and protected fixture cleanup pass. Foundation and
full local Go quality pass, including ordinary/race scripted regressions,
security tools, bounded existing fuzz targets and BSD cross-builds. The ordinary
probe is restored afterward. Exact Conformance head/required CI are recorded in
the PR. Reports contain booleans; raw responses, credentials and private audit
capture are not published.

Remaining policy/session inputs, cursor interleavings, CLI and final native/fuzz/
artifact acceptance stay open. Historical native/fuzz evidence retains its
original sources. AWS reference and dedicated AMD64 performance stay deferred;
this does not close M1 or C1/C2.
