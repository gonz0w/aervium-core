# C0.4 bounded public IAM lists

Status: scoped source decision admitted after independent design review, 2026-10-20. Actor:
Console project agent under the owner's instruction to advance one concrete
existing product issue after the recent Core/Console/Horvium merges. Independent
review of this exact decision precedes implementation. Refs
[Console #11](https://github.com/gonz0w/aervium-console/issues/11) and
[Core #131](https://github.com/gonz0w/aervium-core/issues/131); closes neither.
[PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md), [manifest](manifest.md),
[C0.1](IDENTITY-BETA.md), [C0.2](IAM-USER.md), [C0.3](IAM-ROLE.md).

## Coherent admission

Adopt the two remaining reads in PRD-C0-005 together: ListUsers and ListRoles,
with explicitly initiated, bounded, session-owned pagination. Reuse existing
sign-in, configured IAM origin, session/CSRF/root-origin checks, public TLS/SigV4
transport, redacted errors and script-free HTML. No HTMX/JavaScript, account or
role switching, issuance, mutation, direct Core/database access, native run,
credential provisioning, deployment or adoption of the ten local drafts.
This delivers public list views, not another generic query/cursor framework.
Native/browser/live-Core/resource and full C0/M8 acceptance remain open.

The existing optional `iam_origin` additionally enables:

| Local Console route | Exact behavior |
| --- | --- |
| GET `/iam/users` or `/iam/roles` | Authenticated blank prefix form; zero API work, no session renewal and no retained result rendered. |
| POST same route | Exactly `csrf` and `path_prefix`; one explicit first-page read. Prefix is decoded once, 1..512 bytes, begins `/`, and contains only U+0021..U+007E; preserves bytes/case, no trim. `/` is the explicit form default. This is a conservative Console subset of Core's U+0021..U+007F input range. |
| POST `/iam/users/next` or `/iam/roles/next` | Exactly `csrf` and `page_handle`; one next-page read through an original matching session-owned handle. |

GET on a next route rejects without dispatch. Query strings, unknown/duplicate
fields, body/encoding/method/Origin/CSRF failures and unavailable IAM configuration
use existing strict admission. No browser action, upstream URL, raw marker, page
size or extra filter is accepted. GET does not start enumeration. A start request
invalidates older handles for that same operation only once busy/global-capacity
dispatch admission succeeds; invalid input and capacity refusal mutate no cursor.
It does not consume other
operation/session state. There is no prefetch or automatic retry.

## Fixed request and response contract

Each admitted request makes exactly one IAM HTTPS root Query POST, Version
2010-05-08, `MaxItems=50`, explicit `PathPrefix`, and `Marker` only for next.
Action is fixed by the route. Reuse the exact current session tuple and service
`iam`, region `us-east-1`, no proxy/redirect/trust downgrade or operator credential.
Identity success grants no list permission: current API authorization is decisive.

Require the existing status/content-encoding/type/request-ID/namespace/declaration,
1MiB body, depth16 and10000 XML-token checks. The exact success shape is
`ListUsersResponse/{ListUsersResult/{Users,IsTruncated[,Marker]},ResponseMetadata/RequestId}`
or its ListRoles/Roles equivalents. Only the expected container may contain
repeated `member` children, at most50, with whitespace-only parent text. No other
duplicate field or repeated member is accepted by the existing Get decoders.
No unknown/nested/extra fields, empty invented wrapper, DTD/entity expansion,
multiple document, mismatched namespace/request-ID or truncated byte stream.

Each member uses the complete admitted GetUser/GetRole metadata validation,
including configured-account ARN binding and exact creation/ID/path constraints.
Role trust text remains required, bounded, syntax-validated and discarded before
projection; optional Description and MaxSessionDuration use C0.3 rules. Reject
any member failure for the whole page, including its last member. Names (case-insensitively) and IDs
must be unique within the page, names strictly ordered by case-sensitive Go
string byte order as in the pinned Core implementation, paths match the exact requested prefix, and a
next page's names follow its original prior boundary. Do not infer complete
inventory or snapshot consistency from live name-ordered pages.

IsTruncated is exactly `true` or `false`. True requires at least one member and
one nonempty Marker; false requires Marker absent. Preserve the opaque marker
unchanged, with Core's actual320 UTF-8-byte bound and exact U+0020..U+00FF
codepoint range (including SPACE, DEL and C1), rather than the wider unadopted64KiB
proposal. Never trim or decode
its internal format or print it. Empty complete lists are a valid explicit empty
state. Oversize, inconsistent pagination or repeated markers reject the complete
page; no partial success or cached previous result replaces a failure.

## Original session pagination

Store no rows or public-response documents in session state. Store only bounded
opaque next markers, original operation/prefix/last-name/step state and marker
SHA-256 history, under a fresh256-bit random browser handle. Bind lookup to the
original record/generation/configured account/operation/filter. A handle from
another session, generation, operation or filter, an unknown handle or a
replay of a consumed handle rejects before any API call. Copying the browser
token within the same session before first use is indistinguishable; atomic
first-use consumption admits at most one dispatch, and subsequent copies reject.
Browser sees only that
handle, never the marker, credentials or policy. No decoded browser state grants
read authority. No process/global cursor or persistent cursor store.

Keep at most4 pending handles per session and the existing256KiB aggregate raw
marker ceiling, without eviction of another active operation. Each chain permits
at most64 explicitly requested pages (including its first), with at most64 marker
digests for complete repeated-marker detection. These are reviewed engineering
bounds, not a supported inventory size/performance claim. At the64-page bound,
show the valid current page and an explicit Console pagination-limit notice;
if upstream remains truncated, omit Next and never label inventory complete.
Starting a new list is an explicit new request, not an automatic continuation.

Keep one session request and8 global outbound requests, no queue. Capacity refusal
before dispatch leaves an existing valid handle usable. Once dispatch is admitted,
consume that original handle before the call; no result/error can revive it. A
failed next read requires an explicit fresh list, not replay of the consumed
handle. A new marker cannot repeat any marker in the original bounded chain.
Expiry/logout/clock reversal/Close or authentication/account failure removes all
handles with the existing session revocation and cancels pending API work.

After the API call, recheck the same original session/generation/context/time
under its existing response-admission mutex. Only then create a bounded next
handle and render current rows. Successful explicit reads renew activity; GET,
invalid input, capacity/failure and replay do not. Do not retain an undelivered
handle after a render/write failure. Do not release the response-admission lock
before rendering, or let a different session publish the result. Existing
connection/deadline, no-store/CSP and render256KiB ceilings remain unchanged.

## UI and failure behavior

Add navigation to IAM users/roles lists alongside explicit lookups. Render plain
semantic forms/tables, a named first column, escaped metadata, current read time,
visible prefix and page boundary, an explicit empty state and a Next button only
when a valid bounded handle exists. No aggregate count, fake resources, charts,
raw policy text, marker, local file, Core internal diagnostic or stale result.
Existing style/CSP/script-free/no-store boundaries remain.

Retain C0.2/C0.3 error semantics: authorization denial is403 while keeping identity;
authentication/account mismatch revokes with401; malformed/oversize/network/capacity
failure is503 with a fixed safe notice. A bad/expired/replayed page handle is400
and makes zero API calls. A local session failure goes to sign-in without dispatch.
No raw upstream status/error body, credentials, cursor or policy goes into HTML,
logs, URLs, fixtures or retained evidence. Real browser-history/accessibility and
native TLS/cleanup behavior require their own observed acceptance.

## Required verification

| Family | Required portable evidence |
| --- | --- |
| C04-P01 exact wire | Independent literal first/next requests and SigV4 vectors for both fixed actions; one call, no hidden STS refresh. |
| C04-P02 complete pages | Independent multi-member/empty/truncated literals, all row traits and final-member fault; `Zed,alpha` accepts and `alpha,Zed` rejects under Core byte ordering; duplicate/order/prefix/account/namespace/request-ID/marker/limit/type failures yield zero page. SPACE/DEL and UTF-8 byte-vs-rune marker limits are explicit vectors; opaque `+`/`%` forward unchanged. |
| C04-P03 admission | Both routes' GET zero work; invalid CSRF/Origin/session/method/form/prefix/handle/extra/query inputs do not dispatch. |
| C04-P04 original cursor | Actual original session handles; cross-session/action/filter/old-chain/replay refusal; unchanged opaque forwarding; repeated marker,64-page and capacity bounds; no raw marker in HTML. |
| C04-P05 lifecycle | Original concurrent logout/expiry/clock/Close/account/authentication cuts cancel or reject before rendering; busy/global-capacity behavior; no stale or partial page. |
| C04-P06 output | Semantic escaped rows, empty/failure/current-time/prefix/Next/limit states, role-policy/credential/marker sentinels absent; render failure removes undelivered handle. |

Run baseline, ordinary/race/fuzz checks and unexecuted BSD cross-compilation at
the signed final candidate, with independent exact-source review and ordinary
required CI/signature/DCO/conversation gates. Add bounded list fuzz targets to the
existing direct make target; no generic runner or new native attempt. Refresh
pinned Core/Conformance source blobs before coding. The candidate remains source
only; do not close #11/Core131/M8 or promote prior native/browser receipts.
