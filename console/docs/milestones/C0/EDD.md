# EDD — C0 shell and identity boundary

**Status:** C0.1 implementation refinements adopted by the [scoped decision](IDENTITY-BETA.md),
2026-10-19; remaining mechanisms are proposals.  
[PRD](PRD.md) · [Test Design](TDD.md) · [source manifest](manifest.md).
No new runtime dependency or Core contract is adopted here. C0.1 uses ordinary
full HTML without scripts/HTMX. The [C0.2 decision](IAM-USER.md) additionally
adopts the explicit GetUser target/signing/session/error/projection path only;
wider HTMX remains deferred. The [C0.3 decision](IAM-ROLE.md) admits
explicit GetRole metadata and bounded trust-document syntax validation/discard;
trust-policy inspection, role switching and issuance remain deferred.

The [C0.4 decision](IAM-LISTS.md) admits both list reads with strict member
projection, 320-byte opaque markers and atomic single-use server cursor state.
Its precise cursor/order/dispatch/output limits govern this source increment;
wider browser/native/resource acceptance remains open.
The [C0.5 decision](IAM-ROW-LOOKUP.md) adds explicit per-row metadata forms using
the unchanged protected lookup handlers; list rendering performs no extra read.

## 1. Architecture and boundaries

```text
Browser -- HTTPS forms/full HTML or HTMX --> Go Console
   opaque cookie                           session/CSRF + escaped templates
                                           bounded caller-specific API client
                                               | HTTPS + header SigV4
                                               v
                                      configured IAM / STS public listeners
```

Use Go's standard library for the proposed session store, random tokens, HTTP/TLS
client, bounded Query/XML adapter and `html/template`. HTMX remains the existing
architectural choice; exact asset version, provenance and integrity admission
are prerequisites to implementation, not selected here. Do not import Core
internal packages/serializers or read its storage. Existing Console architecture
is adopted; every detailed mechanism here is a proposed refinement.

## 2. Authentication entry and credential custody

Recommend a script-free, same-origin HTTPS sign-in page. A fresh pre-authentication
cookie and server-held random CSRF token protect its form; reject missing or
foreign Origin and invalid tokens before credential parsing/API work. The form
has password-type credential controls and no echo on failure. Request-body,
access/proxy/trace logging must exclude these controls; browser password-manager
behavior is a qualification concern, not a guarantee from autocomplete hints.
No third-party asset or HTMX executes on the entry page.

Accept only an explicit temporary credential tuple (access-key ID, secret and
nonempty session token); absence of a token rejects rather than accepting a
long-lived access key. Local shape checks cannot establish credential type or
expiration: the configured STS listener must authenticate `GetCallerIdentity`,
and the returned ARN must be the allowed configured-account assumed-role form.
Compare the account, stable caller identity and expected partition; reject
mismatch, malformed response or non-role identity without allocating a session.
No role issuance/chaining, password exchange or guessed token-expiry decoder.

The credential source is the user's separately authorized issuance workflow.
Console does not provide it or request access to an operator key. Temporary
credentials necessarily pass through the user's browser form and Console memory;
this limited exposure requires D1 acceptance. Long-lived cloud keys must never be
submitted. No credentials appear in the resulting HTML, cookie, local/session
storage, history state, URLs, metrics or retained receipts. The remaining
credential lifetime is not disclosed by GetCallerIdentity and is not inferred
from a browser-supplied timestamp. Upstream expiry may therefore precede local
expiry and must fail closed on the next API call.

## 3. Session state, CSRF and termination

Recommend a 32-byte `crypto/rand` opaque session identifier in a
`__Host-aervium-session` cookie with Secure, HttpOnly, SameSite=Strict, Path=/,
no Domain and no persistent expiry. Store only its digest as the lookup key.
Server state owns caller/account/environment, temporary credential tuple,
creation/last-user-activity timestamps, CSRF secret and a monotonically increasing
local generation. Replace pre-auth state with a fresh session and CSRF secret;
never adopt a client-selected identifier. No signed browser bearer containing
cloud credentials. This follows the separation described by
[OWASP session guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

Use an in-memory, bounded, single-process store. Proposed idle limit is five
minutes; absolute limit fifteen minutes, checked before each dispatch and again
before rendering. Background/asset requests do not extend idle time. No refresh,
remember-me or browser-close guarantee. Clock rollback/invalid time state ends
affected sessions; use monotonic elapsed time within a process. Restart ends all
sessions, not an invitation to reconstruct them from old cookies.

POST logout and any context/session transition require a constant-time-checked
synchronizer token plus exact allowed Origin. Reject absent/foreign Origin for
these forms; GET is side-effect-free. Apply the same checks to HTMX requests;
`HX-Request` is untrusted presentation input. SameSite supplements CSRF checks,
not replaces them; see [OWASP CSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).
No cross-origin CORS access. Local link/return targets must be allowlisted route
identifiers, not arbitrary URLs or strings copied into response headers.

Logout, expiry, explicit local invalidation or authenticated upstream token
rejection increments/revokes the generation under synchronization, removes
credentials/cursors and expires the cookie. Cancel pending API work; before
publishing any result, recheck session/generation under the same ownership used
for response admission. Already delivered bytes cannot be recalled, so do not
promise erasure from screenshots, browser memory or network peers. Bound request
lifetimes and test concurrent logout/render ordering. GC removes references;
Go memory handling is not a secure-erasure guarantee.

Logout ends Console access only. The Core contract has no session-revocation API;
source-key deactivation does not revoke existing STS sessions. Never delete a role
or key as logout cleanup. Upstream credentials remain usable elsewhere until
their own expiry or an independently supported administrative action.

## 4. Endpoint and account trust

Operator-owned startup configuration selects one account, Console origin, IAM
origin, STS origin, explicit CA bundle and signing region. Validate it before
serving sign-in. Recommend direct TLS, TLS 1.2 minimum and ordinary chain/name
validation; no insecure skip verification, TOFU, browser-selected CA, host override
or ambient proxy. Trust-store and endpoint changes require restart, ending sessions.
Private CA/public CA selection follows D2, not automatic machine-wide trust.

The API client allows only configured HTTPS origins and the Core root `/` path;
service/listener identity and signing scope come from configuration. Disable
redirect following and environment-derived proxies. Resolve/dial only configured
hosts using the approved deployment network policy; do not discover endpoints
from API errors, ARNs, metadata services or user input. A valid certificate alone
does not prove the expected account: identity/account response checks remain
mandatory. Never trust inbound Forwarded/X-Forwarded-* to set origin or security.
A reverse proxy needs a separately specified trusted-hop/TLS/header contract.

The inspected Core developer contract names `us-east-1`; preserve that exact
scope for its qualified target, with IAM/STS versions from PRD. M2 private endpoint
schema is not a public discovery API and grants Console no certificate/database
access. No dynamic account/region switching in this slice.

## 5. Public reads and rendering

Server route handlers map to the five PRD operations, fixed action/version and
explicit allowed parameters. No generic browser-supplied action/URL adapter.
Build and sign one exact form POST body to the configured listener. Use strict
bounded decoding for Query envelopes, namespaces, request-ID correlation, fields,
counts and page state according to the pinned Core/Conformance contracts.
Reject duplicate/ambiguous/malformed fields, DTD/external entity constructs and
unexpected content. Future wire additions require contract review; do not silently
claim their support. The Console implements its own adapter tests, not copied
Core expectations as an independent oracle.

`GetCallerIdentity` authenticates identity only, bypassing action-policy denial
in the Core contract. Each IAM operation uses the caller's own credential tuple;
API denial is authoritative. No cached permissions or parsing policy documents
into an authorization engine. `GetUser` always supplies explicit UserName,
including for role-session callers. Validate resource fields and configured-account
ARN consistency before projection; never perform fallback reads as an operator.

Store pagination markers server-side under a random page handle bound to session,
generation, account, service, operation and filter. Browser gets only the handle;
replay in another binding rejects without an API call. Forward the original opaque
marker unchanged. One next-page action consumes one request; no total count or
snapshot promise. Changing filter discards its cursor chain. Bound handles and
reject repeated upstream markers/inconsistent IsTruncated/Marker state as invalid
upstream data. Show “More results available,” not an invented total.

Full pages and fragments render the same typed projection with Go
[contextual escaping](https://pkg.go.dev/html/template); never mark API strings as
trusted HTML/JS/URL. No raw policy document rendering. Recommend CSP limited to
self-hosted admitted assets, no inline script/eval, object-src none,
base-uri none, frame-ancestors none and form-action self; exact HTMX configuration
must disable eval/script processing and pass actual-browser tests. HTMX must not
turn resource text into executable attributes. Use Cache-Control: no-store,
Referrer-Policy: no-referrer and nosniff. Disable HTMX history snapshots for
sensitive pages; its [history behavior](https://htmx.org/docs/#history-support)
requires explicit testing. Expired fragments must replace sensitive content with
a safe sign-in state or validated same-origin navigation, never embed a full login
page inside a resource row. No-JS forms take the ordinary full-page path.

## 6. Proposed engineering ceilings

These proposed values bound the first implementation and can be amended with
reviewed evidence; none are measured SLA or imported dashboard budgets.

| Boundary | Proposed ceiling / behavior |
| --- | --- |
| Sessions/pre-auth records | 128 authenticated + 128 pre-auth records; pre-auth expires in 2 minutes; reject new admission at capacity, no active-session eviction |
| Browser requests | 16 KiB headers, 16 KiB sign-in/form body, 10-second total handler deadline; malformed/oversize input rejected before outbound work |
| Outbound work | One API call per UI action, 5-second total call deadline within handler deadline; 8 global in-flight calls, 1 per session; no waiting queue or automatic retry |
| API response | 1 MiB total body, at most 50 rows for list reads, 320 UTF-8-byte marker (C0.4), depth 16 and 10,000 XML tokens; reject overrun before template rendering |
| Cursor storage | At most 4 handles and 256 KiB retained opaque markers per session; expire with session; 64 pages/marker digests per chain; admitted first dispatch discards its same-operation chain; capacity refusal preserves state |
| Render/assets | 256 KiB rendered document/fragment, 256 KiB combined initial CSS/HTMX assets; measure before admission; render overflow produces bounded safe error |

The response cap may reject a valid unusually large role/trust document even
though it is not displayed. Report “response exceeds Console limit,” not an empty
or absent resource. Do not truncate XML and render it as valid. M1 model validation
still applies; smaller Console limits are a documented product limitation.
Timeout, cancellation and capacity rejection preserve the read-only operation
allowlist. Do not increase limits/retry automatically after a failing run.

## 7. Failure, audit and operation

| Condition | Browser result / server action |
| --- | --- |
| No/expired/invalid local session | Clear local sensitive state; sign-in-required view; no API dispatch |
| Valid identity, IAM denial | Access denied on that operation; keep identity context; no enumeration fallback |
| Modeled missing entity | Resource unavailable/not found for that authorized request; no assertion about another account |
| Empty valid list | Explicit empty state for current filter, distinct from failure |
| Valid truncated list | Current page plus bounded Next; never label inventory complete |
| TLS/account/signature/token failure | Safe verification/sign-in error; account mismatch or authenticated token rejection ends local session; no trust downgrade |
| Timeout, capacity, invalid XML, oversized reply, upstream failure | Bounded unavailable/invalid-response notice, no raw body or stale result substituted; user may explicitly retry later |

Record sanitized event kind, allowed operation, outcome class, duration/limit hit
and a Console-generated correlation identifier. Do not retain submitted secrets,
raw XML, markers, policy documents, cookie/CSRF values or credential-derived
identifiers. Raw upstream messages are never browser content or log text. Validate
upstream request IDs before internal correlation; treat them as untrusted input.
Audit retention/access and shipping follow an approved deployment policy; this
packet adds no audit transport/service. The Core API's own audit remains its own
contract. Do not claim exactly-once distributed audit or durable Console sessions.

Future runbooks must cover trust/config validation, capacity/expiry failures,
credential incident response, restart/logout limitations and exact owned fixture
cleanup. Upgrade/restart invalidates sessions and cursors; rollback to a prior
binary starts fresh, with no stored credential migration. No HA, sticky-session
load balancer or shared session database is introduced. D1–D3 remain open;
numeric limits, actual browser pins and native evidence require engineering
review under the existing design gate.
