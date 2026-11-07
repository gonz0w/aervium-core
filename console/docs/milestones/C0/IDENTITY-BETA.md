# C0.1 protected sign-in and caller identity

Status: **Approved implementation scope; portable candidate only.**
Date: 2026-10-19. Owner: Cam (`@gonz0w`). Refs
[Console #11](https://github.com/gonz0w/aervium-console/issues/11) and
[Core #131](https://github.com/gonz0w/aervium-core/issues/131); closes neither.
[PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md), [manifest](manifest.md).

## Authority and precise product boundary

After proposal #25 merged at `cdae402dfb7c0b004f11e4429bfc488ba31f623a`, the
maintainer accepted temporary scoped role credentials through the protected
sign-in flow and explicitly said SSO/MFA can wait until post beta. The subsequent
task authorizes security review and implementation of the smallest well-specified
read-only slice, ordinary reviewed PRs and merges. No live credential issuance,
security-setting change, native run or deployment is authorized.

Adopt D1 for this slice: an existing user supplies separately issued temporary
assumed-role credentials. SSO/MFA integration is post beta; this neither removes
an issuer's existing MFA requirements nor claims this manual flow supplies MFA.
Use a separately scoped read-only role. GetCallerIdentity proves authenticated
identity, not that its policies are least privilege, and reports no expiry.
The Console cannot inspect policy or certify the issuer's scoping from this API.

Adopt D2/D3's conservative engineering defaults only for a single-process direct
TLS implementation: one operator-configured Console origin, STS origin, explicit
CA trust, account and `aws` partition; signing region `us-east-1`; five-minute
idle/fifteen-minute absolute sessions; two-minute pre-auth state. These are safety
ceilings, not measured capacity or an approved deployment. Organization-specific
proxy/CA/account requirements must be reconciled before deployment. No forwarded
header, ambient credential chain, proxy environment or browser input selects them.

The configured Console origin must use browser-stable port and IP spelling:
omit default 443, use unpadded decimal non-default ports and canonical dotted IPv4
or compressed hexadecimal IPv6. Reject legacy numeric IPv4 forms at startup.
This prevents browser serialization from changing the authority against the exact
Host/Origin checks; it does not qualify a browser or relax request matching.
STS origin parsing is unchanged; see the [support boundary](../../compatibility/c0-identity.md).

C0.1 implements only sign-in, freshly fetched caller identity, expiry and POST
logout. The only outbound operation is `GetCallerIdentity` version `2011-06-15`.
Each identity-page navigation performs one current authenticated read; no cached
identity is shown after a failure. No IAM lists/details, mutation, AssumeRole,
cursor, dashboard, account switch, automatic retry/poll, HTMX or script asset is
implemented. The four IAM reads in the wider C0 proposal remain future work.
The ten unrelated dirty primary drafts remain excluded and unadopted.

## Security design review and implementation contract

The review identified these required defenses before implementation:

| Threat | C0.1 control and residual limit |
| --- | --- |
| Login CSRF / fixation | Fresh 32-byte pre-auth cookie and independent server CSRF token; exact Origin plus constant-time token check. Consume pre-auth once before outbound work. Allocate a new authenticated token; no submitted ID adoption. |
| Credential disclosure | Password controls on script-free form, no echo, no request/body/error logging, no URL/browser storage. Credentials exist only in bounded server memory. Go GC is not secure erasure. Browser password-manager behavior still needs browser qualification. |
| Long-lived / foreign identity | Require nonempty temporary tuple, verify STS response, exact configured account and assumed-role ARN/UserId relationship. Local shape checks alone cannot prove type, scoping or expiration. |
| Cross-origin / proxy confusion | Direct TLS only, exact Host and configured origin; reject missing/foreign Origin on POST. Forwarded and HX headers confer no authority. Secure/HttpOnly/Strict __Host cookies, no Domain/persistent lifetime. |
| TLS / redirect / SSRF | One configured root HTTPS STS target, explicit CA/name verification, no redirects, environment proxies, discovery or URL override. Independent TLS fixture failures must create no session. Network egress policy remains a deployment gate. |
| Revoked / expired / concurrent state | Check idle/absolute/clock-regression bounds before dispatch and under the response-admission lock; one in-flight request per session. Logout removes record, drops credential references and cancels work. A late response cannot publish after invalidation. Already delivered bytes cannot be recalled. |
| XML / response confusion | Bound bytes/tokens/depth, exact namespace/envelope/fields and correlated 32-hex request ID. Reject unknown/duplicate/mixed/nested leaf content, DTDs, unsupported declarations and trailing roots; never display raw errors/XML. |
| Resource exhaustion | 128 sessions + 128 pre-auth records; 16 concurrent handlers; 8 global outbound slots; 1 per session; reject without queue. 16 KiB headers/forms, 5-second API/10-second handler and write budgets, 1 MiB XML, 256 KiB render ceiling. No retry or active-session eviction. |
| Browser content | html/template escaping, restrictive script-free CSP, no-store, no-referrer, nosniff and no CORS. Semantic headings/forms, focusable notices and honest unsupported-service labels. Browser history/assistive-tech behavior remains unqualified. |

Response admission and logout serialize under the session lock. A successful
admission may finish writing while logout waits, bounded by the server write
deadline; after logout's invalidation completes, no later admission can publish
that session. Cancellation prevents pending API responses from being admitted.
This states the ordering that tests must prove rather than promising retroactive
revocation of delivered bytes. Logout affects only the Console, never upstream
STS credentials. Every unsuccessful STS verification, including transport or
invalid-response failure, drops the local session and requires a new sign-in;
this conservative first-slice behavior avoids caching an unverified identity.
The session pins the first validated Account, ARN and UserId. Every fresh STS
response must match all three before rendering; even a different valid role in
the same account invalidates the session. The pinned identity is a comparison
binding, never a cached response or authorization decision, and is dropped with
the credentials when the session ends.

New pre-auth and authenticated records are also revoked if their initial HTML
response cannot be rendered or completely written. Remove the record, drop
credential/identity/CSRF references and cancel its context under the same admission
lock. A cookie header may already have reached the peer; it must no longer select
live state. Do not retry the write or API request. This cleanup cannot recall
delivered bytes, and does not invalidate an existing session merely because a
later read response could not be delivered.

Use the Go 1.27.3 standard library without runtime module dependencies. Its
TLS/XML/template/HTTP security patch level is intentional. Reuse Core's pinned
toolchain artifacts and installer provenance; do not change a machine toolchain.
No HTMX version is needed for this no-JavaScript slice. New runtime assets require
their own admission before use. Default logs contain fixed startup/failure classes
only; no access logs or credential-derived correlation data are added.

## Portable test contract

Existing C0 IDs remain authoritative, narrowed here to implemented behavior:

- C0-AUTH-001/C0-API-001: one independently checked signed STS form request;
  correct temporary identity only; no IAM/issuance operation or hidden retry.
- C0-CSRF-001/C0-LEAK-001: wrong/missing Origin/token, duplicate forms/cookies,
  unknown fields, oversized body and forged HX/forwarded headers reject before
  outbound work. Credentials never appear in HTML, cookies or fixed errors.
- C0-SESSION-001/C0-RACE-001: exact idle/absolute/pre-auth expiry, fake clock
  rollback, restart, capacity, fixation/replay, concurrent logout with held API
  response and one-in-flight admission; no result after revocation.
- C0-TRUST-001/C0-CONTEXT-001: configured CA/name/account, redirects, proxy
  environment, encoded target/config confusion and malformed identity. Use only
  local standard-library test TLS fixtures and synthetic non-credential strings.
  Hold a valid same-account changed role, UserId or session name behind a barrier;
  its release must clear the session without rendering either identity or retrying.
- C0-ERROR-001/C0-LIMIT-001: malformed/duplicate/foreign XML, ID mismatch,
  oversized response, timeout and admission saturation; distinguish unavailable
  from an empty inventory. No unsupported operation is advertised as usable.
- C0-HTML-001/C0-SHELL-001: escaped upstream values, cookie/security headers,
  no script or external asset, ordinary forms and explicit region/account context.

Run pinned Go formatting, vet, ordinary/race tests and bounded fuzzing plus the
normal foundation checks. Candidate/source/tree/base, compiler, commands,
actual counts/failures/skips and process ownership belong in PR evidence.
Portable success is not a browser/native/production acceptance claim.

The first combined check stopped at Gitleaks on a credential-shaped literal
containing the public synthetic SigV4 HMAC; that failure is retained. A narrowly
tested exception was considered locally and withdrawn before publication. Keep
the independent digest/signature in ordinary structured JSON testdata, with the
same complete expected Authorization assertion and synthetic inputs. The scanner
configuration is unchanged; regression controls require credential-shaped literals
using that same public test value to remain detectable at both test paths.
No real credential or scanner suppression is admitted.

## Remaining gates and rollback

Keep C0-BROWSER-001, C0-NATIVE-001, C0-ROLLBACK-001, resource measurement and the
full C0 IAM/HTMX matrix open. Supported browsers/assistive technology/OS versions
must be pinned and actually tested before advertising a usable qualified beta.
No live or native execution may be used to fill these gaps in this task.
No deployment sample containing real endpoints, credentials or keys is committed.
Configuration/trust changes require restart; restart/upgrade/rollback starts with
an empty store and requires sign-in again. No persistent migration or HA exists.

Primary security basis (retrieved 2026-10-19):
[OWASP sessions](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html),
[OWASP CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html),
[AWS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html),
[AWS signing](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html),
[Go release security fixes](https://go.dev/doc/devel/release#go1.27.minor).
The pinned Core/Conformance documents remain the exact restricted wire authority;
their canonical revisions were refreshed unchanged before implementation.
