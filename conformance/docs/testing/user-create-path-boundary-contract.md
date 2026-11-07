# User creation and path boundaries

Approved scope: IAM-USER-001, IAM-ID-001, IAM-PAGE-001 and M1-QUERY-001 in the
M1 operation contract and TDD. This follows the existing-user name fix without
changing Core behavior or expanding the supported API.

The pinned [IAM model](https://github.com/aws/api-models-aws/blob/a0767ac42e279dfc8b311564c33436f8abfd3031/models/iam/service/2010-05-08/iam-2010-05-08.json)
has verified SHA256
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.
User creation names accept 1–64 ASCII letters/digits and `_+=,.@-`. Path accepts
`/` or slash-delimited printable ASCII through `~`, up to 512 characters;
PathPrefix accepts a leading slash followed by ASCII through DEL, up to 512,
without requiring a closing slash. Omitted Path defaults to `/`.

## Positive controls and twenty rejected inputs

`checkUserCreateBounds` runs before the main probe user receives a key. It first
requires the complete original two-user inventory, then proves two independently
proposed names absent. It creates the one-character name `_` with omitted Path,
requires complete creation/read/list fields, deletes it and verifies absence
and original inventory. Repeating with explicit `/` requires a fresh ID.

Five name rejections cover empty, 65 characters, space, disallowed punctuation
and non-ASCII; every rejection must preserve the original full inventory.
Eight Path rejections use the now-absent `_` name: empty, missing leading slash,
missing closing slash, space, a control byte, DEL, non-ASCII and 513 characters.
Each must leave `_` absent and preserve the full original inventory.

The second proposed name is exactly 64 characters and includes every allowed
punctuation character. Creation uses a 512-character path containing `!`, `~`,
`+`, comma, ampersand, angle brackets and quotes. The complete path and ARN must
survive Query escaping and SDK decoding unchanged. Its ID differs from both
original users and both deleted `_` users. Uppercase GetUser preserves display
case and all fields; a full sorted inventory contains exactly the three users.

Five successful ListUsers controls use `/`, the exact 512-character path, its
511-character prefix without the final slash, an absent 512-character prefix
and a prefix containing DEL. Expected complete ordered results are respectively
all three users, the maximum user, the maximum user, empty and empty; no final
page may retain truncation or a marker. Seven prefix rejections cover empty,
missing leading slash, space, a control byte, U+0080 (valid UTF-8 immediately above
DEL), non-ASCII and 513 characters. Each preserves all three complete users.

All calls use the pinned official SDK, explicit bootstrap credentials, endpoint,
region and guarded transport. SDK rejection checks require the established API/
HTTP wrappers, exact local code/status, bounded message and valid correlated
SDK/header request ID. The documented SDK header-precedence/message-fallback
limits still apply; these checks do not independently require XML/header ID
equality for every SDK error. Existing raw-envelope checks remain separate.
These are local developer expectations pending the deferred AWS reference gate.

## Resource ownership, bounds and regressions

Cleanup is registered before the first write, only after both proposed names are
proven absent. An independent twenty-second context deletes those two names,
accepts NoSuchEntity for already-absent users, verifies each absent, and verifies
the complete original inventory. Every cleanup result can fail the enclosing
case; successful cleanup cannot hide a failed earlier control. Unknown invalid
names or names returned by the server never become cleanup targets. No original
user is deleted or repaired. Disposable process teardown remains mandatory if a
failed malformed request allocates an unexpected resource.

Passing execution makes 76 SDK calls: three initial inventory/absence reads,
twelve one-character creation/read/list/delete/absence/restoration calls, ten
name rejection/preservation calls, twenty-four path rejection/absence/preservation
calls, three maximum-user creation/read/list calls, five positive prefix calls,
fourteen prefix rejection/preservation calls and five final cleanup reads/writes.
It allocates three temporary users sequentially, uses at most three live users,
and creates no keys, policies, roles or sessions. The existing omitted-bootstrap
and filtered-user-list cases include the result, preserving the ordered
161 SDK / 180 combined cases and JSON schema.

`TestUserCreateBoundsSDKSequenceAndCleanup` uses an independent exact 76-request
oracle, manually specified filtered results and escaped synthetic Query XML
through actual SDK serialization/decoding/signing. It checks default omission,
name/path/prefix lengths/characters, uppercase lookup, full request inventory,
signing scope and absence of tokens. Regressions reject reused IDs, altered
maximum name/path/date, changed reads/inventories, markers on final pages,
unexpected allocation, accepted invalid inputs and bad error metadata. Lost
responses and cancellation at every post-ownership control require only the
bounded fixed-name cleanup. Preexisting names stop before any write/cleanup.
Failed cleanup, persistent users and changed restored originals must fail.
No Core imports, private state or sockets are used by these fixtures.

Ordinary and freshly race-built Core/client execution each pass 180/180 against
merged Core `9f0cb9c3711dfbb5e97c448ac072f8d6ab3c9ecf`, with unchanged ordered
IDs/names versus the existing-user name batch. Public restoration, private audit
pairing/redaction, process shutdown and protected fixture cleanup pass. Foundation
and full local Go quality pass, including ordinary/race scripted regressions,
security tools, bounded existing fuzz targets and BSD cross-builds. The ordinary
probe binary is restored afterward. Exact Conformance head/required CI are
recorded in the PR. Reports publish booleans; no credentials, documents, raw
responses or private audit capture are published.

Other
role/name/path/policy/session boundaries, cursor interleavings, CLI and final
native/fuzz/artifact acceptance remain open. Historical native/fuzz evidence
retains its original sources. AWS reference and dedicated AMD64 performance stay
deferred; this does not close M1 or C1/C2.
