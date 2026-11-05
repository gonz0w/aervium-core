# PRD — C0 shell, sessions and read-only identity

**Status:** C0.1 sign-in/identity slice approved for implementation, 2026-10-19;
wider C0 remains a draft proposal. See the precise [scope and decision record](IDENTITY-BETA.md).  
The [C0.2 decision](IAM-USER.md) additionally admits explicit-name GetUser source
implementation and scoped portable cases. The [C0.3 decision](IAM-ROLE.md) adds
explicit GetRole metadata. The [C0.4 decision](IAM-LISTS.md) admits bounded
ListUsers/ListRoles with original session pagination; HTMX and other role
operations remain proposed.
The [C0.5 decision](IAM-ROW-LOOKUP.md) admits explicit metadata-read forms in
user/role list rows, reusing the existing protected lookup operations.
**Owner/reviewer:** @gonz0w. **Track:** Console C0, program M8.  
**Related:** [EDD](EDD.md), [Test Design](TDD.md), [source manifest](manifest.md).  
**Tracking:** [Console #11](https://github.com/gonz0w/aervium-console/issues/11),
parent [Core #131](https://github.com/gonz0w/aervium-core/issues/131).

## 1. Outcome and scope

Give an existing Aervium API user a small, understandable browser entry point:
verify who they are, see the configured account/environment and signing region,
and browse permitted IAM user/role metadata. The shell supplies service finder,
consistent navigation, headings, breadcrumbs, notices and accessible list/detail
components. IAM/STS availability does not imply an existing browser identity
provider. This packet proposes that missing Console boundary for review.

This is a design deliverable. Approval, implementation and exact-candidate
qualification remain separate. Console C0 is not platform compatibility C0 and
this read-only slice cannot satisfy M8's workload creation/self-hosting proof.

## 2. Persona and workflows

The first user already has separately acquired temporary role credentials for
one configured Aervium account. Proposed entry is an HTTPS form accepting those
credentials, with no script on that page. The user checks the verified account
and caller identity, opens Users or Roles, requests one next page or one detail,
and signs out. A user without list permission can still see their caller identity
and an honest access-denied state. The Console does not grant missing rights.

Temporary-credential entry is approved for C0.1 in the [decision record](IDENTITY-BETA.md), not a claim
of SSO or an admitted Core login endpoint. If it is unacceptable, the usable
sign-in slice waits for a separately reviewed authentication contract; a static
shell or mock sign-in must not be presented as completed authentication.

## 3. API scope

The [C0.3 decision](IAM-ROLE.md) narrowly adopts explicit GetRole metadata with
the existing C0.1/C0.2 boundary. The [C0.4 decision](IAM-LISTS.md) admits the
two list reads below with explicit prefix and server-owned next handles. Trust
inspection, role issuance and wider browser/native/resource acceptance remain deferred.

The [source manifest](manifest.md) pins the approved Core field/transport contract.
The scoped outbound allowlist is:

| Service/version | Operation and request | Displayed result |
| --- | --- | --- |
| STS `2011-06-15` | `GetCallerIdentity`, no operation parameters | `Account`, `UserId`, `Arn` |
| IAM `2010-05-08` | `ListUsers`, explicit `PathPrefix`, opaque next `Marker`, fixed `MaxItems=50` | `Path`, `UserName`, `UserId`, `Arn`, `CreateDate`; page state |
| IAM `2010-05-08` | `GetUser`, explicit `UserName` | Same user fields |
| IAM `2010-05-08` | `ListRoles`, explicit `PathPrefix`, opaque next `Marker`, fixed `MaxItems=50` | `Path`, `RoleName`, `RoleId`, `Arn`, `CreateDate`, optional `Description`, `MaxSessionDuration`; page state |
| IAM `2010-05-08` | `GetRole`, explicit `RoleName` | Same role metadata |

Role API responses also contain `AssumeRolePolicyDocument`; validate the wire
shape but discard that field from the display projection and logs. Trust/policy
inspection, access-key inventories, permissions editing and credential creation
are deferred. No `AssumeRole` call is issued by this Console slice. Naming a
resource is a lookup request, never proof of ownership or authorization.

## 4. Requirements

| ID | Requirement |
| --- | --- |
| PRD-C0-001 | Full HTML navigation, service finder limited to admitted pages, visible account/environment/region and no fake resources or enabled unsupported actions. |
| PRD-C0-002 | Server-owned session; temporary credential material never returned, logged, cached or placed in URLs/browser storage. Reject long-lived credential entry; no shared operator credential fallback. |
| PRD-C0-003 | Only configured trusted HTTPS IAM/STS targets; validate certificate/name and configured account. Browser input cannot select endpoint, CA, signing scope or proxy. |
| PRD-C0-004 | Bound session lifetime; logout/expiry invalidate local use including in-flight responses. Explain that logout does not revoke upstream STS credentials. |
| PRD-C0-005 | Only the five allowlisted reads, using the caller's session credentials. Every IAM read relies on that API's current authorization. Identity success grants no IAM permission. |
| PRD-C0-006 | One bounded page per user action, explicit partial results, opaque context-bound cursors and no automatic pagination/polling/retries. |
| PRD-C0-007 | Same authentication, authorization, CSRF, validation and escaping for full pages and HTMX. Ordinary forms/links work without JavaScript. |
| PRD-C0-008 | Distinguish sign-in required, expired, denied, empty, incomplete, unavailable and invalid-upstream states without exposing raw errors or claiming unknown data absent. |
| PRD-C0-009 | Keyboard, focus, semantic labels/tables, non-color status and screen-reader errors; compact first-use components rather than dashboard/chart adoption. |
| PRD-C0-010 | Sanitized lifecycle/outcome evidence, explicit support boundaries and candidate-bound browser/native qualification; no direct database, Admin diagnostic or hypervisor access. |

## 5. Non-functional goals and proposed limits

Engineering proposes finite starting limits in EDD section 6. They are reviewable
safety ceilings, not measured performance or accepted production capacity. Exact
browser/OS versions and observed resource baselines must be pinned before product
qualification. No availability/latency SLA or invented customer scale is asserted.
The process initially loses all sessions on restart; users must sign in again.

## 6. Exclusions and draft disposition

No mutations, new Core API, federation/password/MFA implementation, cross-account
role switching, operator pages, charts, live metrics, polling, external asset CDN,
new runtime dependency, native launch, deployment or credential setup is included.
The primary checkout's ten dirty dashboard/compatibility files are preserved and
explicitly **not adopted**. Their chart choices, data contracts, numeric budgets
and proposed dashboard scope require separate review; none supply this packet's
requirements. This explicit exclusion does not complete issue #11's broader
review/adoption criterion or close its parent.

## 7. Experience and evidence

IAM is account-scoped. Show the configured signing region as context, without
implying region-specific user inventories or offering an unsupported selector.
Show only the configured account; changing account/environment requires a new
sign-in, never editing a form field in an authenticated session. Service finder
searches local navigation labels and makes no additional API calls.

Successful pages show when they were read and whether more results are available.
A failed refresh clears the resource result from the replacement view and states
that current data could not be fetched. Back/forward and another open tab must
not turn revoked session data into a newly authorized response. Evidence must
cover these behaviors in actual supported browsers; HTTP headers alone are not
proof of browser-history behavior.

## 8. Acceptance and open product decisions

The [C0.1 decision](IDENTITY-BETA.md) adopts D1 and bounded direct-TLS/session
defaults for sign-in/identity only, with SSO/MFA integration post beta. Wider
design acceptance requires maintainer review of PRD/EDD/Test Design, D1–D3
resolution and any existing trust policy reconciliation. Implementation admission
also requires the manifest's Core/Conformance freshness check and dependency/pin
selection. Release requires the TDD gates; documentation checks prove none of the
proposed product behaviors.

| Decision | Recommended proposal | Alternative and consequence |
| --- | --- | --- |
| D1 — Entry policy | Permit manually supplied, separately issued temporary STS credentials for the first controlled Console slice; explain the browser/server exposure and no upstream logout revocation. | Require organizational SSO/MFA before usable sign-in; first approve its missing Core/identity-provider contract. Do not invent a federation endpoint. |
| D2 — Deployment trust | One configured account and explicit HTTPS Console/IAM/STS origins with operator-distributed CA trust; direct Console TLS initially. | Existing organizational proxy/CA/account requirements must be supplied and reconciled before approval; no arbitrary endpoint picker or forwarded-header trust. |
| D3 — Session experience | Five-minute idle and fifteen-minute absolute Console sessions, no persistence or automatic renewal, re-enter temporary credentials after restart/expiry. | Maintainer may choose different reviewed finite values or require persistent/HA sessions, which needs additional design and evidence. Engineering owns implementation limits, not the user. |
