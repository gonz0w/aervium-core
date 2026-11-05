# C0.2 explicit IAM user lookup

Status: scoped source implementation decision, 2026-10-20. Actor: Console project
agent under the owner's instruction to resume Console #11 with the next bounded
read-only slice, scoped design adoption and independent review. Refs
[Console #11](https://github.com/gonz0w/aervium-console/issues/11) and
[Core #131](https://github.com/gonz0w/aervium-core/issues/131); closes neither.
[PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md), [manifest](manifest.md),
[existing C0.1 decision](IDENTITY-BETA.md).

## Requirement and admission

An existing temporary-role session may request the metadata of one explicitly
named IAM user. Adopt only GetUser from PRD-C0-005 and the scoped shell/trust/
session/error/portable test rules below. Wider C0, lists/roles/HTMX, browser/native/
resource/M8 acceptance and all ten primary dashboard drafts remain unadopted or
unqualified. No live credential work or deployment is authorized.

GET `/iam/user` renders a script-free HTML form with zero API calls. POST requires
the existing session, exact Origin and CSRF token; only `csrf` and `user_name` are
accepted. UserName is explicit, byte-preserved, 1..128 ASCII letters/digits or
`_+=,.@-`: no trim, lowercase or omitted-name fallback. Exactly one IAM Query
GetUser/2010-05-08 root POST uses the current session tuple and `us-east-1` signing.
No hidden STS refresh, permission enumeration, mutation, retry or operator fallback.

## Engineering and trust

Extend D2 with optional operator-owned `iam_origin`: fixed HTTPS root origin,
existing explicit CA/name verification, no proxy environment or browser/upstream
endpoint selection. Omission preserves C0.1 configuration/routes and no lookup
link is offered. A present value must be a nonempty canonical HTTPS string;
null/non-string/nested/duplicate forms reject. Changes require restart.
Go1.27.3 stdlib only; no runtime asset.

Reuse one request/session, eight global outbound slots, no queue, 16-KiB forms/
headers, 10-s handler/write and 5-s upstream wall. GET does not renew activity.
Only successful response admission under the original unexpired generation may
update last activity; denial, missing and transient errors do not renew it.
STS and IAM share the same session busy/generation/cancellation lock.
Logout/expiry/Close cancels work, drops credentials and refuses a held
result after invalidation. Already delivered content cannot be recalled.

Success: <=1 MiB, depth16/tokens10000, exact IAM namespace
`https://iam.amazonaws.com/doc/2010-05-08/`, HTTP200 and one Content-Type plus
32-hex X-Amzn-Requestid matching XML. Exact shape:
`GetUserResponse/{GetUserResult/User/{Path,UserName,UserId,Arn,CreateDate},ResponseMetadata/RequestId}`.
No duplicate/unknown/nested leaves, mixed text, DTD/entity constructs, unsupported
declarations, extra roots or compressed body. PasswordLastUsed, Tags and
PermissionsBoundary are unsupported even when empty.

Returned UserName is 1..64 allowed ASCII and equals the requested name ignoring
ASCII case, preserving display case. UserId is 16..128 ASCII letters/digits/
underscore, with no AIDA/fixed-length assumption. Path is exact `/` or <=512 bytes
beginning/ending `/`, all bytes0x21..0x7e; require a full-string match. ARN is
20..2048 bytes and exactly `arn:aws:iam::<account>:user<Path><returned UserName>`.
A definite foreign-account binding ends the session. CreateDate is nonzero
RFC3339 UTC-Z. Render this projection with html/template, existing CSP/no-store
headers and semantic labels; no raw response/error/policy content is displayed.

Error: <=64 KiB, exact IAM namespace and shape
`ErrorResponse/{Error/{Type,Code,Message},RequestId}`, matching header/XML ID,
nonempty bounded leaves and Message<=1024 decoded bytes. Validate envelope and
status before classification; discard Message.

| Exact response | Result/session |
|---|---|
| Sender/AccessDenied/HTTP403 | Fixed denied notice, no result; retain session. |
| Sender/NoSuchEntity/HTTP404 | Fixed unavailable/not-found notice for this request; retain session. |
| Sender/UnrecognizedClientException or ExpiredTokenException/HTTP403 | Invalidate local session/cookie and credential references. |
| RequestExpired400, other codes, malformed/oversized reply, TLS/timeout/transport | Fixed503, no result/retry/stale fallback; retain session until local expiry. Request timestamp failure is not proof of credential expiry. |
| Definite foreign identity/account | Invalidate session; fixed verification failure. |

The existing STS policy is unchanged. A pinned caller comparison identity grants
no IAM permission; the IAM response is its current authorization decision. No
user result, search history, raw body/message or credential-derived log is stored.

## Independent test and decision basis

Explicit GetUser avoids adding cursors before a working metadata lookup. The
optional explicit IAM target avoids inferring one from STS. Independent design
review specified these portable C0-API/DENY/CONTEXT/CSRF/SESSION/RACE/LIMIT/HTML/
ERROR/LEAK-001 acceptance cases before implementation:

- Literal request bytes and signing service, 128-byte input, case preservation,
  exactly one IAM call and no hidden STS/mutation/retry.
- Zero calls for GET, absent target, invalid name, CSRF/Origin/session/capacity
  rejection; reject query-string or submitted target/action configuration.
- Independent success/error XML checks exact fields, ID/path/ARN/date bounds,
  name relation, header/XML IDs, unknown/empty/duplicate fields and status mismatch.
- Hold responses across logout/expiry/Close: no late admission. Denial/missing
  preserve session; modeled authentication failure ends it.
- Escape malicious printable path/ARN; never expose synthetic credential/error
  sentinels, scripts or raw bodies. Preserve semantic form/account context.
- Existing C0.1 tests pass. Bounded ordinary/race/fuzz use owned portable synthetic
  fixtures only, no native campaign, PostgreSQL, live credentials or deployment.

The pinned Core/Conformance subset in the manifest governs this source. The
[AWS GetUser reference](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetUser.html)
corroborates the lookup name bound; its extra response fields are not supported
by inference. Current canonical contract bytes must be reconciled before source
acceptance. Scoped independent review and exact command/source/effect receipts
belong in the PR. Portable results close no native/browser/resource gate.
Rollback disables optional IAM configuration or restores a reviewed binary;
restart invalidates local sessions without credential migration or deletion.
