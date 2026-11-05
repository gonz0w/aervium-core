# C0.3 explicit IAM role lookup

Status: scoped source decision, 2026-10-20. Actor: Console project agent under
the owner's instruction to continue the next concrete product increment with
focused design and independent review. Independent review of this exact decision
precedes implementation. Refs [Console #11](https://github.com/gonz0w/aervium-console/issues/11)
and [Core #131](https://github.com/gonz0w/aervium-core/issues/131); closes neither.
[PRD](PRD.md), [EDD](EDD.md), [TDD](TDD.md), [manifest](manifest.md),
[C0.1](IDENTITY-BETA.md), [C0.2](IAM-USER.md).

## Requirement and admission

An existing temporary-role session may request metadata for one explicitly named
IAM role. Adopt only GetRole from PRD-C0-005 and the following portable rules.
Reuse C0.1/C0.2 entry, operator-owned trust, session, ceilings and script-free
HTML. Lists/cursors/HTMX, trust-policy inspection, role switching/issuance,
mutations, wider C0/M8 acceptance and the ten primary dashboard drafts remain
deferred. No live credentials, native/browser campaign or deployment is admitted.

The existing optional `iam_origin` enables GET/POST `/iam/role` and its navigation
link alongside `/iam/user`. No new configuration is introduced. Omission leaves
both IAM routes unavailable. GET renders an authenticated blank form, makes zero
API calls and does not renew activity. POST accepts only `csrf` and `role_name`,
with the existing exact Origin, CSRF, session, method, header and form admission.
RoleName is explicit, decoded once, 1..64 ASCII letters/digits or `_+=,.@-`.
Preserve bytes/case; no trim, lowercasing, ARN or self-role fallback.

Exactly one HTTPS root IAM Query POST has Action=GetRole, Version=2010-05-08
and the explicit RoleName. Header SigV4 uses service `iam`, region `us-east-1`
and the current session tuple. No hidden STS refresh, enumeration, mutation,
operator credential, retry, prefetch or persistent result/search state.

## Engineering and projection

Success requires HTTP200, one supported Content-Type, no encoding, one 32-hex
X-Amzn-Requestid matching XML, and exact IAM namespace
`https://iam.amazonaws.com/doc/2010-05-08/`. The exact shape is
`GetRoleResponse/{GetRoleResult/Role,ResponseMetadata/RequestId}`. Role has seven
required leaves: Path, RoleName, RoleId, Arn, CreateDate,
AssumeRolePolicyDocument, MaxSessionDuration; Description alone is optional.
Duplicate/unknown/nested fields, unexpected non-namespace attributes, mixed parent
text, DTD/custom/external entity declarations, unsupported declarations, multiple
roots and compressed data reject. Exact matching xmlns declarations and ordinary
predefined/numeric XML text decoding remain supported by the existing parser. Tags,
PermissionsBoundary and RoleLastUsed reject even when empty. Existing whole-body
1MiB, XML depth16/tokens10000 and render256KiB ceilings remain unchanged.

| Field | Exact rule |
| --- | --- |
| RoleName | 1..64 allowed ASCII; equals requested name ignoring ASCII case, preserving display case. A role different from the caller is allowed when the API authorizes it. |
| RoleId | 16..128 ASCII letters/digits/underscore; no AROA or fixed-length assumption. |
| Path | `/` or <=512 bytes, leading/trailing `/`, every byte0x21..0x7e; full-string match. |
| Arn | 20..2048 bytes; exactly `arn:aws:iam::<configured account>:role<Path><returned RoleName>`. A definite valid foreign-account binding ends the session. |
| CreateDate | Nonzero RFC3339 UTC-Z. |
| MaxSessionDuration | Canonical decimal3600..43200 inclusive. Display seconds as role configuration; it describes neither the current credential expiry nor Console session lifetime. |
| Description | Absent or present-empty are distinct. Preserve whitespace and at most1000 Unicode code points, each TAB/LF/CR or U+0020..U+00FF. UTF-8 may use2000 bytes; do not apply the nonempty/trimmed leaf rule. |

Render only these metadata fields with html/template, the existing CSS, semantic
labels, no-store/CSP and account/environment/caller context. No trust document
is a member of the Role projection. No raw error/body or policy content is
displayed, logged, retained in a session or put in a receipt.

## Required opaque document validation

AssumeRolePolicyDocument is a required nonempty childless wire leaf. Accept only
RFC3986 unreserved ASCII or valid percent triplets; decode exactly once with
percent-component semantics. A bare plus rejects; `%2B` is a literal plus and
`%25` is not decoded a second time. Bound the encoded leaf at786432 bytes and
decoded source at262144 bytes, valid UTF-8 and1..131072 Unicode code points,
each TAB/LF/CR or U+0020..U+00FF. The 1MiB response ceiling also applies.

Require one complete JSON object with no trailing document, depth<=16,
tokens<=10000 and no duplicate decoded object keys. These are generic syntax
checks only; escaped Unicode inside JSON strings is not a raw-source character
violation. Preserve leading/trailing JSON whitespace during validation, then
discard all document text before constructing the display projection. Do not
evaluate principals, statements, conditions, trust authorization or Core's2048
trust quota. That quota excludes whitespace and is not a raw field-size limit;
valid whitespace-heavy source documents above2048 bytes must work. Any missing,
malformed or over-limit required document rejects the complete response with a
fixed unavailable notice, never a truncated or partially successful role.

## Errors, sessions and limits

Reuse the exact C0.2 bounded IAM error envelope and classification. Validate
namespace/shape/status/type/header/XML ID and <=1024-byte Message before
classification; discard Message. Sender/AccessDenied403 gives a fixed403 notice;
Sender/NoSuchEntity404 gives fixed unavailable/not-found404. Both retain the
session and do not imply existence. Sender/UnrecognizedClientException or
ExpiredTokenException403 ends the local session/cookie/credentials with401.
RequestExpired400, other codes, wrong status/type, malformed/oversized XML,
TLS/timeout/transport failure give fixed503 without retry or stale fallback and
retain the local session until expiry. Definite foreign account ends it.

STS/GetUser/GetRole share one request per session and eight outbound slots with
no queue. Existing16 handlers,128 sessions,16KiB forms/headers,5-second upstream
and10-second handler/write limits apply. GET/errors do not renew activity; only
successful admission under the original unexpired generation updates last use.
Logout/expiry/Close cancels work and refuses a held result after invalidation.
Already delivered content cannot be recalled. Identity success grants no IAM
permission; each fresh IAM response decides that read.

## Portable test admission

Before implementation, independently review this decision and current immutable
Core/Conformance contracts in the manifest. Then add meaningful synthetic cases
for C0-API/DENY/CONTEXT/CSRF/SESSION/RACE/LIMIT/HTML/ERROR/LEAK-001:

- Literal request `Action=GetRole&RoleName=Lookup%2BRole%3D%40.test&Version=2010-05-08`
  and independent full SigV4/HMAC oracle, fixed service/region/session, one IAM
  call and no STS/mutation/retry. Name0/1/64/65, case and encoded punctuation.
- Zero API work for GET/absent IAM/invalid form/name/CSRF/Origin/session/query/
  method/capacity; one shared busy gate across all three reads.
- Independently written success XML; remove/duplicate each required field,
  reject extensions/nesting/framing, names/IDs/paths/ARNs/dates/durations outside
  bounds and preserve absent/empty/whitespace/1000-Latin1 Description. Foreign
  account revokes; a distinct same-account target role is valid.
- Trust percent/UTF-8/source-count/JSON/depth/token/duplicate-key failures,
  decode-once and escaped-Unicode positives, whitespace-heavy >2048 source,
  exact source limits and complete-response rejection on overrun.
- Exact error/status/type/ID classification, denial after successful STS,
  fresh changed/deleted/recreated metadata, no prior-result fallback. Hold
  GetRole across logout/expiry/Close and prove no late admission/renewal.
- Escaped malicious printable Description/path/ARN, semantic form/context and
  no raw policy/error/credential sentinel in responses or session projection.
  Existing C0.1/C0.2 ordinary/race tests and bounded two-worker envelope fuzz pass.

Use only owned portable synthetic fixtures and exact command/source/effect
receipts. No native, live Core/browser/resource or release evidence is claimed.
Rollback omits optional IAM configuration or restores a reviewed binary;
restart drops sessions without credential/state migration or deletion.
