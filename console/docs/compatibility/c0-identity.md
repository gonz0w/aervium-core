# C0 identity and explicit IAM metadata support boundary

Date: 2026-10-20. [C0.1 scope](../milestones/C0/IDENTITY-BETA.md) and
[C0.2 user](../milestones/C0/IAM-USER.md) and
[C0.3 role](../milestones/C0/IAM-ROLE.md) and
[C0.4 lists](../milestones/C0/IAM-LISTS.md) scoped decisions.
This records implementation scope; exact candidate test results belong in the PR.

See [the current module pin](../../.go-version) and [combined toolchain](../../../docs/engineering/go-1.27.5-security-review.md)
for new builds. The following version history applies to the original evidence.

The Go pin was updated to 1.27.3 on 2026-10-21 for the
[GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) `crypto/x509` fix, using the
[official release](https://go.dev/doc/devel/release#go1.27.minor) and checksum
ledger. Historical 1.27.2 results remain tied to their original candidates.
The existing five artifact targets and local-only bootstrap policy are unchanged.

| Surface | Implemented boundary | Qualification still required |
| --- | --- | --- |
| Browser entry | Script-free HTTPS forms, temporary assumed-role tuple, fixed account/environment, server-owned session/CSRF | Actual supported browsers, password managers, history/cache behavior, keyboard and assistive technology |
| Public API | STS 2011-06-15 GetCallerIdentity and optional IAM 2010-05-08 explicit-name GetUser/GetRole and bounded ListUsers/ListRoles; one header SigV4 root POST per read in us-east-1; explicit CA/name validation | Current Core integration and actual native TLS deployment; no AWS/reference execution performed |
| User lookup | Script-free explicit name form; exact five-field metadata projection, current IAM authorization response, no cached result; denial/missing retain the session and modeled authentication failure ends it | Core integration, browser and native qualification; no policy inference or credential issuance |
| Role lookup | Script-free explicit name form; exact metadata, optional Description and configured duration; required percent-encoded trust JSON is bounded/validated then discarded; shared IAM session/error rules | Core integration, browser/native/resource qualification; no trust inspection, role switching or issuance |
| User/role lists | Explicit path-prefix forms, one complete page of at most50 rows per action, exact Core name byte order, opaque markers hidden under original session-owned single-use handles; 64-page partial limit and no prefetch/retry | Live Core pagination/mutation and real browser/native/resource evidence; no snapshot or total-inventory claim |
| List-to-detail navigation | An explicit script-free metadata-read form per row submits its name to the existing protected lookup; current IAM authorization and metadata are required, with no list-result fallback or cursor consumption | Actual browser/accessibility and live-Core qualification; list permission grants no detail permission |
| Identity | Configured aws account and assumed-role ARN/UserId relationship; each fresh response must match the initial Account/ARN/UserId or end the session; no policy inference | Upstream role/issuer scoping is operator-owned; identity success grants no IAM permission |
| Sessions | In-memory, 128 auth/128 pre-auth, five-minute idle/fifteen-minute absolute; logout/cancellation and restart invalidation | Browser/native/recovery/resource acceptance; no upstream token revocation or HA |
| Returning to sign-in | A mapped expired/clock-regressed session is revoked and its cookie cleared before rendering a fresh sign-in form with zero API calls; a current session retains its identity-page redirect without activity renewal | Actual browser history/cache and accessibility qualification; fresh credentials still require current STS verification |
| Pending sign-in | Server Close cancels initial STS work even after its one-use pre-auth record is consumed; request cancellation still propagates, late replies cannot create a session, and pending/global handler slots drain | Native process shutdown/resource qualification; no claim that a noncooperative transport can be forcibly drained before it returns |
| Initial response failure | Failed or short entry/sign-in HTML writes revoke the new local record and cancel its context; failed sign-in drops retained credential/identity/CSRF references, and any delivered cookie no longer selects live state; no retry | Actual browser/network failure qualification; delivered bytes cannot be recalled and established sessions retain their existing read-response policy |
| Runtime/tooling | Go standard library only, with no HTMX or scripts | FreeBSD/OpenBSD execution, production egress/trust/configuration and deployment review |
| Other C0/M8 | Explicitly unavailable: IAM policies, HTMX, account switching, mutations and credential issuance | Wider C0 design and Console11/Core131/M8 acceptance remain open |

The program requires an explicit operator-owned configuration file (`-config`)
with the required string fields `origin`, `sts_origin`, `account`, `environment`,
`listen`, `ca_file`, `certificate_file` and `key_file`. Optional `iam_origin` enables
metadata lookup and list routes/links; omission preserves C0.1 behavior. A present value must be a
nonempty string, and null, duplicate, nested or unknown fields reject. The IAM
origin uses the same explicit CA/name and fixed HTTPS-root transport policy.
Origins are HTTPS origins
without path/query/userinfo. The Console origin omits default port 443 and uses
decimal non-default ports without leading zeros. IP literals use canonical dotted
IPv4 or compressed lowercase hexadecimal IPv6 (including hexadecimal mapped
IPv6); legacy integer, shortened, octal and hexadecimal IPv4 forms reject at
startup. Numeric final DNS labels that browsers interpret as IPv4 also reject.
This follows the [URL port](https://url.spec.whatwg.org/#port-state) and
[host serialization](https://url.spec.whatwg.org/#concept-host-serializer) rules
for these address forms and keeps configuration consistent with exact Host/Origin checks;
requests are never normalized to grant admission. The STS origin contract is
unchanged. These portable parser/request checks are not browser qualification.
Listen is a numeric address with the same port as the
direct Console origin. CA trust is supplied explicitly; no ambient credential,
proxy or endpoint provider exists. Configuration contains no access credential.
The server has no HTTP, proxy-header, setup, certificate creation or installation
mode. Do not start it with live inputs under a source-only task authorization.

Configuration/trust changes require restart and all sessions are lost. Rollback
starts a previous reviewed binary with an empty store, without credential/state
migration. Public/administrative upstream credentials are never rotated or revoked
as Console logout cleanup. A portable TLS fixture pass does not qualify a native
service, a user browser, persistent secrets custody or a production rollout.

STS and IAM responses reject repeated `Content-Encoding` fields, including an
empty first field followed by an encoding or two empty fields. The STS portable
regression uses actual synthetic loopback TLS responses for initial sign-in and
fresh identity reads: malformed encodings neither create a session nor retain an
existing identity/credential tuple. An absent or single empty field remains valid;
no compressed representation is accepted and no automatic retry occurs. This is
response-admission evidence, not live-Core or native qualification.

The shared Query XML reader rejects repeated attribute names on the same element,
including identical default or prefixed namespace declarations, before any
identity/resource projection or modeled IAM error classification. Distinct valid
aliases, case-distinct/Unicode prefixes and matching redeclarations on separate
elements remain supported. This tightens malformed-response admission without
changing the configured namespace, account or public operation contract.

Protected forms also reject repeated `Content-Encoding` fields before reading
the body, authenticating credentials or dispatching an IAM request. Rejection
preserves the original pre-authentication record, session and pending list cursor;
it does not sign out or consume an otherwise usable form. Portable regressions
exercise all eight POST routes with absent/single-empty positive controls and
both orders of encoded/empty duplicates plus repeated empty values. This strict
request admission supplies no browser, proxy or native qualification.
