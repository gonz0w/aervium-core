# C0.5 explicit metadata reads from IAM list rows

Status: scoped source decision admitted after independent design review,
2026-10-20. Refs [Console #11](https://github.com/gonz0w/aervium-console/issues/11)
and [Core #131](https://github.com/gonz0w/aervium-core/issues/131); closes neither.
[PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md),
[user lookup](IAM-USER.md), [role lookup](IAM-ROLE.md), [lists](IAM-LISTS.md).

## Product outcome and boundary

An IAM list row offers an explicit metadata-read button so users need not copy
the displayed name into the separate lookup form. This implements the already
admitted list/detail workflow and navigation in PRD-C0-001/005/007/009. Reuse the
existing protected POST `/iam/user` or `/iam/role`: exactly `csrf` plus the row's
validated `user_name` or `role_name`, preserving case and bytes. No new route,
public API operation, upstream contract, runtime dependency, configuration,
script/HTMX, cache or permission model.

Only pressing that row's button submits the normal lookup. Rendering a list,
following its navigation or reading a next page starts no extra API call. The
existing exact Origin/CSRF/session/busy/capacity/name validation and original
generation response admission remain decisive. A hidden name is ordinary
untrusted input, never authority; changing it receives the same existing lookup
validation and current IAM authorization. List permission grants no GetUser or
GetRole permission. There is no fallback, STS refresh, mutation, prefetch or retry.

The lookup result is a fresh full page with its own read time, existing validated
metadata projection, error semantics and safe navigation back to the list form.
The old row is not displayed as a current detail on denial, missing or failure.
An existing pending list handle is neither submitted nor consumed by a detail
read; its original lifecycle/expiry and explicit new-list invalidation remain.
Authentication/account failure still revokes the session and all cursors.
Live inventory can change between list and lookup: the API response is current,
and this introduces no immutable-resource or snapshot promise.

## Rendering and portable cases

Add a labelled metadata column with a script-free form per row. A visible button
label includes the displayed resource name and operation context, so keyboard and
assistive technology users can distinguish rows. Use html/template for the name
in both visible text and hidden value and the original page's CSRF token. The
route and field name are fixed per list type. All existing no-store/CSP, 50-row,
form and 256-KiB render ceilings still apply. No marker, trust document or
credential appears in the row form. Browser behavior remains unqualified.

Portable tests must inspect the rendered forms for both list types, multiple
names and ASCII punctuation (including `+`, `=`, comma and `@`).
Extract and submit the actual returned row form, then require exactly one correct
GetUser/GetRole request and matching current metadata, with zero hidden STS or
other reads. Test current API denial despite list success, stale/invalid CSRF,
edited invalid names and unchanged original pending next handle. Check no stale
row metadata on error, no raw marker/trust/credential material and render limits.
Existing shared session/race/admission cases continue to govern the reused
handlers; do not duplicate every handler test as row wiring tests.

Run required repository checks and relevant ordinary/race/fuzz tests, independent
exact-source review and exact-head signature/DCO/CI/conversation gates. This is
source-only product progress. Current live-Core, real browser/accessibility/
history/password-manager, native/resource and C0/M8 acceptance remain open. No
native execution, live credentials/accounts, deployments, persistent-access or
security-setting changes are authorized by this decision. The ten dirty primary
drafts remain excluded and preserved.
