# Test Design — C0 shell and read-only identity

**Status:** C0.1 portable cases approved by the [scoped decision](IDENTITY-BETA.md),
2026-10-19; wider cases remain proposed/unexecuted.  
The [C0.2 decision](IAM-USER.md) adds explicit GetUser portable cases only;
native/browser/resource acceptance remains unexecuted.
The [C0.3 decision](IAM-ROLE.md) adds explicit GetRole portable cases, including
optional Description, opaque document validation/discard and shared admission.
The [C0.4 decision](IAM-LISTS.md) adds C04-P01–P06 portable list, full-page
validation, exact request/signature, original cursor, capacity/lifecycle and
output-failure cases. Both list fuzz targets use the existing bounded make target.
Actual browser/native/live-Core/resource acceptance remains unexecuted.
The [C0.5 decision](IAM-ROW-LOOKUP.md) requires actual rendered-row form submission,
exact current detail requests, denial/input safety and pending cursor preservation.
[PRD](PRD.md) · [EDD](EDD.md) · [source/reference manifest](manifest.md).

## 1. Objectives and references

Prove that the proposed Console renders only bounded, currently authorized API
results under the correct session/account, without leaking credentials or gaining
backend authority. Prove both ordinary HTML and HTMX interaction behavior. A mock
page, a passing repository check and historical Core native evidence cannot
establish this behavior. Use stable case IDs below when implementation is admitted.

Core/Conformance revisions, API versions and exact fields are pinned in the
manifest. Pin the eventual Console compiler, admitted HTMX asset, browsers,
assistive technology and native BSD releases in the implementation receipt before
execution. No version or dependency is installed by this packet. AWS CLI/SDK and
Terraform are not Console runtime dependencies; their independent platform gates
remain with their owners. AWS reference and dedicated AMD64 performance remain
deferred and must not be run to fill this packet's missing evidence.

## 2. Requirement traceability

| PRD requirement | Cases | Level / gate |
| --- | --- | --- |
| PRD-C0-001 | C0-SHELL-001, C0-BROWSER-001 | T1/T2/T6 shell and browser |
| PRD-C0-002 | C0-AUTH-001, C0-LEAK-001 | T1/T2/T3/T6 auth and security |
| PRD-C0-003 | C0-TRUST-001, C0-CONTEXT-001 | T2/T3/T4 trust and account isolation |
| PRD-C0-004 | C0-SESSION-001, C0-RACE-001 | T1/T2/T3/T6/T7 termination |
| PRD-C0-005 | C0-API-001, C0-DENY-001 | T2/T3/T4 exact public contract |
| PRD-C0-006 | C0-PAGE-001, C0-LIMIT-001 | T1/T2/T4/T9 bounded resources |
| PRD-C0-007 | C0-CSRF-001, C0-HTML-001 | T1/T2/T6 browser security |
| PRD-C0-008 | C0-ERROR-001 | T1/T2/T6/T7 error states |
| PRD-C0-009 | C0-BROWSER-001 | T6 accessibility and no-JS |
| PRD-C0-010 | C0-LEAK-001, C0-NATIVE-001, C0-ROLLBACK-001 | T3/T6/T8 evidence and lifecycle |

## 3. Portable component cases (future T1/T2)

- **C0-SHELL-001:** navigation/service finder makes zero API calls; unsupported
  services/actions are unavailable with honest labels. Identity/account/region
  persist in full and fragment layouts. Changing an apparent account or route
  parameter cannot change trusted context.
- **C0-AUTH-001:** valid independently scripted assumed-role identity creates one
  fresh session; missing token, rejected token, user ARN, foreign account, malformed
  identity and capacity exhaustion create none. Supplying a future expiry does
  not extend the server lifetime. No credential issuance call occurs. Failure
  output never echoes any submitted field; replace pre-auth ID and CSRF secret.
  Error and short writes of entry/sign-in HTML revoke the newly allocated record,
  clear its credential/identity/CSRF references and cancel its context. Even if
  cookie headers were sent, replay cannot reuse that record or dispatch API work.
  Pending/handler/outbound slots drain without retry. Successful entry and sign-in
  controls retain usable state; already-established sessions are unchanged.
- **C0-SESSION-001:** fake clock/random source exercises exact idle/absolute edges,
  clock regression, expired pre-auth, restart and unknown/fixed/replayed cookie.
  Assets/background requests cannot renew activity. Logout idempotently invalidates
  the local record/cursors and clears cookie, without any IAM mutation or STS
  revocation call. Upstream authentication rejection invalidates local state;
  ordinary IAM AccessDenied does not masquerade as an authentication failure.
  Direct GET `/signin` at an idle/absolute expiry edge or after clock regression
  revokes the original record, drops credentials/cursors, clears its cookie and
  returns a fresh pre-auth form without API work or original activity renewal.
  Boundary-minus-one and current-session controls retain the existing redirect.
  Old pre-auth forms reject; the actual new form requires a new successful STS
  read before issuing a different authenticated session cookie.
- **C0-CSRF-001:** sign-in/logout/context forms reject missing/mismatched token,
  foreign/missing Origin, wrong method and oversized input before outbound work.
  Repeat with forged HX-Request and forwarded headers; safe GET never logs out or
  changes account. SameSite cookie presence alone cannot make a negative pass.
  Repeated Content-Encoding fields reject before reading the body on sign-in,
  logout and every IAM lookup/list/next POST. Verify zero dispatch, unchanged
  original pre-auth/session/cursor state and successful reuse of that exact form;
  absent and single-empty encoding fields remain positive controls.
- **C0-TRUST-001:** independent local HTTPS fixture presents wrong CA/name, expired
  certificate and redirect to another origin; no destination fallback or credential
  forwarding. Ambient HTTP_PROXY/HTTPS_PROXY and malicious endpoint/CA inputs
  cannot change configuration. Check exact host, root path, service, version,
  signed POST bytes and configured region. Transport failures remain distinct
  from a modeled API denial. TLS fixture certificates are test-only, never real
  platform credentials.
  Repeated Content-Encoding response fields reject even when the first is empty;
  exercise initial sign-in and fresh identity reads, no retry, no new session or
  stale caller result, and complete local session revocation after a failed read.
- **C0-CONTEXT-001:** two synthetic sessions with distinct identities/accounts in
  separately configured test instances never share result/cursor/cache state.
  Foreign ARN/account values reject even with an otherwise valid envelope.
  Session context cannot be selected from form/HTMX attributes.
- **C0-API-001:** independent byte-level oracle checks exactly the five allowed
  Action/Version combinations and fields, one call per action, `MaxItems=50`,
  explicit UserName/RoleName and no credential mutation/AssumeRole. Validate complete
  response envelope/status/namespace/correlated request ID and projected values;
  remove trust documents from all rendered projections. Do not derive expected
  payloads using the implementation serializer.
- **C0-DENY-001:** scripted GetCallerIdentity succeeds under denied IAM policy;
  actual IAM reads still deny and no operator fallback occurs. Exercise permission
  change between pages and resource delete/recreate with different immutable ID.
  No cached permission claim, omitted-UserName role lookup or cross-account read.
- **C0-PAGE-001:** zero/first/next/final pages, live changes between pages and
  changed filters. Repeated/missing/foreign/wrong-operation markers and stale
  handles reject. Match each exact opaque outbound marker; no hidden paginator,
  second-page prefetch or assumed total/snapshot. Bound handle eviction and count.
- **C0-LIMIT-001:** exact-limit and limit+1 headers/forms, XML bytes/tokens/depth,
  rows, marker/cursor memory, rendered bytes and session/admission concurrency;
  slow/incomplete body, cancellation, deadline exhaustion and no queue/retry.
  Overlarge but otherwise valid role document yields an explicit limit error,
  never a truncated success. Measure calls/bytes/time/peak retained objects
  independently, not only returned status.
- **C0-HTML-001:** malicious names/descriptions/ARN/error/request-ID strings,
  encoded markup and attribute payloads remain text. Reject malformed/duplicate
  XML, DTD/entity declarations and unknown fields. Full and fragment handlers
  share the same authenticated typed projection; invalid/expired fragment request
  cannot render a sign-in form inside stale sensitive resource markup.
  Reject repeated XML attribute names per element, including identical default/
  prefixed namespace declarations on roots and nested containers. Exercise all
  five success decoders and four IAM error paths; preserve distinct namespace
  aliases and matching redeclarations on separate elements.
- **C0-ERROR-001:** independently exercise empty, missing, denied, expired,
  capacity, timeout, invalid reply and TLS failure; no raw upstream message/body,
  credential, marker or false “no resources” fallback. Failed refresh does not
  silently show prior data as current. Request-ID corruption cannot inject logs.
- **C0-RACE-001:** hold a response behind a deterministic barrier, then logout,
  expire, restart/recreate or invalidate its session before release; no result
  from the old generation is admitted. Include simultaneous tabs and fragment
  completion order. Cancellation alone is insufficient without the generation
  assertion. Data already sent before logout is explicitly outside erasure claims.
  Hold initial sign-in STS work after pre-auth consumption, then Close the server:
  all pending request contexts must cancel, no authenticated cookie/session or
  identity may publish, and pending/outbound/handler counts drain. Also release a
  valid response from a transport ignoring cancellation and require refusal;
  preserve browser-request cancellation as an independent positive control.
- **C0-LEAK-001:** use unique synthetic sentinels in each secret/token/cookie/policy/
  marker and inspect browser responses, URLs/history, sanitized logs/metrics and
  receipts for forbidden values. Record booleans/hashes, never the sentinels or
  raw bodies. Verify configured access logging and error paths, not only templates.

## 4. Browser/system acceptance (future T6)

**C0-BROWSER-001:** qualify named versions of at least one Chromium-family browser
and Safari/WebKit before claiming their support; expand only with explicit evidence.
Check sign-in, identity, list/detail, next page, denial, expiry and logout with JS
enabled and disabled. The credential page must load no scripts or third-party
requests. Test CSP with the admitted HTMX asset/config, full/fragment parity,
keyboard traversal, focus after swaps, heading/table labels, screen-reader error
announcements, zoom/narrow viewport and reduced motion. Preserve failure/skip
results; browser family names without versions are not qualification.

Test two tabs, back/forward, restored history after expiry/logout and delayed
fragments. Sensitive HTMX content must not enter history snapshots or browser
storage. Verify cache/history behavior on the actual supported browsers; document
any unavoidable already-delivered-content exposure accurately. A no-store header
assertion alone does not pass the browser case. Automated accessibility checks
supplement manual keyboard/screen-reader evidence; they do not substitute for it.

## 5. Native/public contract acceptance (future T3/T4/T5)

**C0-NATIVE-001:** separately approve a finite disposable run with exact Console,
Core and Conformance revisions and environment/tool hashes. Use only public IAM/
STS listeners and separately prepared account/temporary-role fixtures. Verify
actual allowed/denied reads, account identity, token expiry, trust failures and
local logout behavior on admitted BSD deployment targets. No direct database or
Admin diagnostics oracle, no credential dumps, no unbounded fixture allocator.
Independent expected wire/field assertions must survive realistic API errors.

Core/Conformance own their mutation/setup contracts; Console's read-only allowlist
must remain unchanged even when the external fixture owner creates/removes test
resources. A future run's approval explicitly lists those effects, limits and
cleanup ownership. This document authorizes no native launch, live authentication,
AWS comparison, account/resource mutation or new credential creation.

Terraform provisioning and self-hosted workload creation remain Core M8's T5/T6
gates, outside this read-only slice. Do not report them as passed or waived.

## 6. Failure, upgrade and resource evidence (future T7/T8/T9)

**C0-ROLLBACK-001:** restart/upgrade/rollback invalidates prior cookies and cursors;
no recovered credential file, old generation or resumed session survives. Missing
or invalid trust configuration prevents sign-in. Test API outage and process stop
with owned clients drained/cancelled and no retained fixture credential material.
No persistent migration or HA continuity is promised.

Measure EDD ceilings on exact supported candidates: rendered/asset bytes,
per-request deadlines, in-flight counts, cursor/session memory and error behavior
at admission capacity. Report actual RSS/latencies and environment without an
invented throughput/SLA target. A limit breach fails the candidate or requires a
reviewed design change; do not reinterpret the limit after observing failure.
Dedicated AMD64 performance remains deferred rather than claimed by portable data.

## 7. Fixture lifecycle and gates

Portable fixtures use synthetic identities and private temporary directories;
loopback TLS tests require their normal execution authorization. Register every
owned file/process/listener before creation; close/reap and verify cleanup on
success/failure. Preserve compact sanitized commands, revisions, outcome counts,
failures and teardown assertions. Retain bulky material under the user's last-two
completed-runs policy plus active and unresolved-failure holds. Do not treat this
policy as deletion authority: any later irreversible disposal needs its exact
approved effect/scope and fresh identity checks. No real keys or captured customer
data in repository/test fixtures, logs, screenshots or published evidence.

This documentation candidate requires `make check lint test secrets` and signed
review/CI through the existing repository workflow; it has no runtime changes.
Future product admission requires approved D1–D3 and PRD/EDD/TDD, selected/pinned
assets/toolchain and fresh Core/Conformance contract review. Future release requires
all applicable cases above, independent source review, native/browser/resource
receipts and exact fixture lifecycle evidence. Mark NOT_RUN and blocked honestly;
no mocked sign-in, historical native record or passing documentation check closes
C0 implementation, M8, or platform C1/C2/C3/C4 compatibility acceptance.
