# C0 source and research manifest

**Status:** Draft design basis, 2026-10-19. No product implementation or
qualification was run. [PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md).

This is the retained basis of proposal #25. The later [C0.1 scope](IDENTITY-BETA.md)
adopts temporary-entry/post-beta SSO sequencing and a bounded implementation from
Console `cdae402dfb7c0b004f11e4429bfc488ba31f623a`. Core/Conformance canonical
revisions below were refreshed unchanged. The original runtime/tooling basis was
Go 1.27.2 stdlib only,
with Core's exact `tools/go-artifacts.json` and `tools/bootstrap-go.py` from
`57ca8c8c` reused with attribution. There is no HTMX asset in C0.1. Portable test
receipts bind the eventual candidate in its PR; browser/native/product acceptance
remains open and the older research record below is not rewritten as execution.

Toolchain security update, 2026-10-21: the active `.go-version`, `go.mod` and
artifact ledger now select Go 1.27.3, following the official
[release record](https://go.dev/doc/devel/release#go1.27.minor) and
[distribution checksums](https://go.dev/dl/?mode=json&include=all), to resolve
[GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in `crypto/x509`. The original
1.27.2 basis and immutable source hashes below remain historical provenance;
they do not qualify the updated toolchain. The installer is unchanged and the
ledger keeps the same five build targets. Exact updated candidate verification
belongs in its PR; no browser, native or live-Core qualification is implied.

The [C0.2 decision](IAM-USER.md) admits only explicit-name GetUser. On 2026-10-20,
the scoped Core operation-scope, identity store, Query IAM/handler and SigV4 verifier
blobs were compared against canonical `d0f26db8fe9c0fe34b71c7e4da26f8d13ef6e968`;
all five were byte-identical to the pinned Core basis. Conformance Query success
and error contracts were byte-identical at canonical
`e52f2fc4d4e013c36fecc42d7fe832369b982662`. This is a seven-blob scope refresh,
not a requalification of the full historical manifest or a runtime integration.

## Exact inspected revisions

- Console `049797c0d04479e5001ba057eeba1b30a0a3089c`, tree
  `e9df5fe12f2880eeb0347476b8af6840506fbfe1` (clean design base).
- Core `57ca8c8cd580234864260a7de3d97b5f0c132d81`, tree
  `58f890cd97024d2a7106ab9ca34d967a0db2ed72` (merged source checkpoint).
- Conformance `1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9` (canonical checkpoint).

Read immutable Git blobs, not primary checkout drafts. The initially available
historical Conformance revision was reconciled against the canonical object;
all six inspected identity/wire/traceability documents below have identical bytes.
The primary Console branch/status and all ten dirty file hashes are preserved in
the coordinator's local evidence. No dirty dashboard material is adopted.

## Contract interpretation and missing interfaces

Core operation-scope is Approved through Core PR #4. It permits separate IAM/STS
TLS Query root listeners with header SigV4 and exact modeled fields, not a browser
login service. The configured developer signing region is `us-east-1`; IAM version
is `2010-05-08` and STS version `2011-06-15`. GetCallerIdentity requires valid
authentication but bypasses action-policy denial. Omitted GetUser is not a way
for a role session to become a user. List markers bind account/action/filter;
pagination is live, not a snapshot. Source-key deactivation does not revoke
already issued sessions. No browser login/federation, permission-discovery,
account-enumeration, public certificate discovery or token-revocation API was
found in the admitted operation contract. These gaps cannot be filled by naming
invented routes. Console-local forms/session handlers in this packet are proposals,
not additions to Core's public API.

Core's M2 endpoint trust document admits a bounded private schema/profile, not
an executable discovery/listener surface available to Console. Core's identity
matrix records source-bound developer/native observations and open released
compatibility gates. Conformance independently describes complete Query
success/error envelopes and user/role pagination; those expectations guide
future adapter tests but do not establish a tested Console implementation.

Core's M8 roadmap requires Terraform provisioning, self-hosted Console deployment
and a user creating/managing a workload through APIs. This read-only C0 design
cannot close it. Existing Console architecture is authoritative for API-only
Go/HTML/CSS/HTMX boundaries; the detailed session/trust/limit proposals require
review. Issue #11 was Ready research in the coordinator's 2026-10-19 pickup;
status does not grant implementation or select dirty dashboard proposals.

## Source hashes

| Repository | Immutable document | SHA-256 |
| --- | --- | --- |
| console | [AGENTS.md](https://github.com/gonz0w/aervium-console/blob/049797c0d04479e5001ba057eeba1b30a0a3089c/AGENTS.md) | `9d3f928b26f3b67f5d92bd52ceb7e33d1e86477c2a9e90be86e93dfbd7178a88` |
| console | [docs/roadmap.md](https://github.com/gonz0w/aervium-console/blob/049797c0d04479e5001ba057eeba1b30a0a3089c/docs/roadmap.md) | `bdc388d66f73c5d068dd8c2b1f103da59c0b911863b78ac6bd39859c42c8a2c4` |
| console | [docs/architecture.md](https://github.com/gonz0w/aervium-console/blob/049797c0d04479e5001ba057eeba1b30a0a3089c/docs/architecture.md) | `68842a3b5a666f2ed72516b71ca42cc5d7429828588afa39185f225683ff0d2c` |
| console | [docs/aws-familiar-ux.md](https://github.com/gonz0w/aervium-console/blob/049797c0d04479e5001ba057eeba1b30a0a3089c/docs/aws-familiar-ux.md) | `8369a7732acd14cb50b9a2ba6a9d7c86c1d08de2f2a6c75e250789b7d7cf4bdf` |
| console | [docs/testing.md](https://github.com/gonz0w/aervium-console/blob/049797c0d04479e5001ba057eeba1b30a0a3089c/docs/testing.md) | `f0a38308dc1bfe46f300ed0b78273b57c712c293cbfb66ea561111cc81c1195b` |
| console | [docs/process/document-lifecycle.md](https://github.com/gonz0w/aervium-console/blob/049797c0d04479e5001ba057eeba1b30a0a3089c/docs/process/document-lifecycle.md) | `e69ed9de71649742c0e1c8dc30d43cfe9d4e167044576b114aff7ebffe694449` |
| core | [docs/milestones/ROADMAP.md](https://github.com/gonz0w/aervium-core/blob/57ca8c8cd580234864260a7de3d97b5f0c132d81/docs/milestones/ROADMAP.md) | `86e6dcfbe532aa832b6e8d9feb9d9b8c47c1d900e04a0ce57b8e7758eb9754cb` |
| core | [docs/milestones/M1-compatibility-identity/operation-scope.md](https://github.com/gonz0w/aervium-core/blob/57ca8c8cd580234864260a7de3d97b5f0c132d81/docs/milestones/M1-compatibility-identity/operation-scope.md) | `98abd85b40fbd42377eba873116ff4aa924aecaf112f099edd55a5879f28ec8c` |
| core | [docs/milestones/M1-compatibility-identity/EDD.md](https://github.com/gonz0w/aervium-core/blob/57ca8c8cd580234864260a7de3d97b5f0c132d81/docs/milestones/M1-compatibility-identity/EDD.md) | `9ff10ad60f8114044a3f485dc345e5275b5c8a8d80b768713de04b4c04a85b3a` |
| core | [docs/compatibility/M1-identity-probe.md](https://github.com/gonz0w/aervium-core/blob/57ca8c8cd580234864260a7de3d97b5f0c132d81/docs/compatibility/M1-identity-probe.md) | `e44f792e937093b850224f42add6610c798592b4923b5fa4a1cbd5961bac7af7` |
| core | [docs/milestones/M2-bootstrap-control-plane/endpoint-trust-schema-v1.md](https://github.com/gonz0w/aervium-core/blob/57ca8c8cd580234864260a7de3d97b5f0c132d81/docs/milestones/M2-bootstrap-control-plane/endpoint-trust-schema-v1.md) | `12b989948b930a849cf77254bd2562462a39b6aff25a50ab896d1cf2c4197caf` |
| conformance | [docs/testing/query-success-contract.md](https://github.com/gonz0w/aervium-conformance/blob/1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9/docs/testing/query-success-contract.md) | `36524df5307c9294d3cab2d758e8e33ea71ed4818e6a69064b9b123415fd77f9` |
| conformance | [docs/testing/query-error-contract.md](https://github.com/gonz0w/aervium-conformance/blob/1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9/docs/testing/query-error-contract.md) | `46ec3879ae9e0bac9f7529f19bfb58b56606691da57d3cb36f3e388afd08220d` |
| conformance | [docs/testing/user-pagination-contract.md](https://github.com/gonz0w/aervium-conformance/blob/1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9/docs/testing/user-pagination-contract.md) | `82987b3fbe797cae0e5b8778410e952c29bfeff28c112231d2c2466be85b64f8` |
| conformance | [docs/testing/role-pagination-contract.md](https://github.com/gonz0w/aervium-conformance/blob/1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9/docs/testing/role-pagination-contract.md) | `be8816f95c10ca52f825d4c5eb366836960e9ac9cf04d8eb0af32ace1e67b2c2` |
| conformance | [docs/testing/session-result-contract.md](https://github.com/gonz0w/aervium-conformance/blob/1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9/docs/testing/session-result-contract.md) | `7487f8515ee4e6882a53a21af0996b37ebb566360feaf37e6608f1f2ac47f89b` |
| conformance | [docs/testing/M1-operation-traceability.md](https://github.com/gonz0w/aervium-conformance/blob/1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9/docs/testing/M1-operation-traceability.md) | `b4662151af49ed629195c18b25d69df647ffcb7dde32e9aff65362146da62ee8` |
| conformance | [docs/compatibility-levels.md](https://github.com/gonz0w/aervium-conformance/blob/1ea80cbe3ba56f70f4d8f3ce936e635256d25bf9/docs/compatibility-levels.md) | `d72ca8b3360686c27649c7796ae1ff1e79405f74c9ff640baa7fb32fbda20386` |

## Primary technical references

Retrieved 2026-10-19 as design guidance, not observed deployment behavior:

- [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): server session state, cookie properties, lifecycle and expiration.
- [OWASP CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html): synchronizer-token and origin defenses; cookie policy is supplemental.
- [Go html/template](https://pkg.go.dev/html/template): contextual escaping and trusted-template assumptions.
- [HTMX documentation](https://htmx.org/docs/): progressive server rendering and history behavior. An HTMX asset version and security configuration remain implementation admission work.

No AWS calls or new model/SDK/CLI/Terraform/native-platform pins were selected.
The exact existing Core operation contract and its linked pinned model records
remain the API shape authority. No browser, Go toolchain or HTMX version was
executed or qualified in this documentation task. Before implementation, reconcile
any source/API changes against these hashes, pin actual runtime/assets and record
supported browser/OS versions. Reference website retrieval is not a dependency
admission, an AWS equivalence claim or an accepted architecture decision.

## C0.3 role contract refresh — 2026-10-20

The [C0.3 decision](IAM-ROLE.md) admits explicit GetRole only. These immutable
canonical blobs were fetched and hashed before implementation; Core source was
compared byte-for-byte with the local exact canonical-tree equivalent. This is
source reconciliation, with no live API/native/Conformance execution.

| Repository/revision | File | SHA-256 |
| --- | --- | --- |
| aervium-core `46500e66410f7ec4d8503a2ae904ea622a3d63fe` | [docs/milestones/M1-compatibility-identity/operation-scope.md](https://github.com/gonz0w/aervium-core/blob/46500e66410f7ec4d8503a2ae904ea622a3d63fe/docs/milestones/M1-compatibility-identity/operation-scope.md) | `98abd85b40fbd42377eba873116ff4aa924aecaf112f099edd55a5879f28ec8c` |
| aervium-core `46500e66410f7ec4d8503a2ae904ea622a3d63fe` | [internal/identity/store.go](https://github.com/gonz0w/aervium-core/blob/46500e66410f7ec4d8503a2ae904ea622a3d63fe/internal/identity/store.go) | `90c551610e81725f9202730d99bd261631d39d431114438056e724424af376b2` |
| aervium-core `46500e66410f7ec4d8503a2ae904ea622a3d63fe` | [internal/identity/roles.go](https://github.com/gonz0w/aervium-core/blob/46500e66410f7ec4d8503a2ae904ea622a3d63fe/internal/identity/roles.go) | `f190fa026cf90a4fa3c05de2c97a80aa3725c3ec68b3b83efb31b0127fb45f17` |
| aervium-core `46500e66410f7ec4d8503a2ae904ea622a3d63fe` | [internal/policy/policy.go](https://github.com/gonz0w/aervium-core/blob/46500e66410f7ec4d8503a2ae904ea622a3d63fe/internal/policy/policy.go) | `47542891fc65b91cb7d9dbacf12136853764ad16a20eae8182e2610bb50c2573` |
| aervium-core `46500e66410f7ec4d8503a2ae904ea622a3d63fe` | [internal/queryapi/iam.go](https://github.com/gonz0w/aervium-core/blob/46500e66410f7ec4d8503a2ae904ea622a3d63fe/internal/queryapi/iam.go) | `d28093d78e3c5a27ec315719a03a531d9dfc898ed383ec19cc1bbf35ee04cc86` |
| aervium-core `46500e66410f7ec4d8503a2ae904ea622a3d63fe` | [internal/queryapi/handler.go](https://github.com/gonz0w/aervium-core/blob/46500e66410f7ec4d8503a2ae904ea622a3d63fe/internal/queryapi/handler.go) | `b93a7315cd9385e88140747233c3fe2e8c8d531fdf2aaebcb810e09b83d3e3bd` |
| aervium-core `46500e66410f7ec4d8503a2ae904ea622a3d63fe` | [internal/sigv4/verify.go](https://github.com/gonz0w/aervium-core/blob/46500e66410f7ec4d8503a2ae904ea622a3d63fe/internal/sigv4/verify.go) | `129f606ffc7fa04a0cc11c0c9f763eac73f958ae41c8c8c629bd0212a5f1753e` |
| aervium-conformance `e52f2fc4d4e013c36fecc42d7fe832369b982662` | [docs/testing/query-success-contract.md](https://github.com/gonz0w/aervium-conformance/blob/e52f2fc4d4e013c36fecc42d7fe832369b982662/docs/testing/query-success-contract.md) | `36524df5307c9294d3cab2d758e8e33ea71ed4818e6a69064b9b123415fd77f9` |
| aervium-conformance `e52f2fc4d4e013c36fecc42d7fe832369b982662` | [docs/testing/query-error-contract.md](https://github.com/gonz0w/aervium-conformance/blob/e52f2fc4d4e013c36fecc42d7fe832369b982662/docs/testing/query-error-contract.md) | `46ec3879ae9e0bac9f7529f19bfb58b56606691da57d3cb36f3e388afd08220d` |
| aervium-conformance `e52f2fc4d4e013c36fecc42d7fe832369b982662` | [docs/testing/role-pagination-contract.md](https://github.com/gonz0w/aervium-conformance/blob/e52f2fc4d4e013c36fecc42d7fe832369b982662/docs/testing/role-pagination-contract.md) | `be8816f95c10ca52f825d4c5eb366836960e9ac9cf04d8eb0af32ace1e67b2c2` |

## C0.4 list contract refresh — 2026-10-20

The [C0.4 decision](IAM-LISTS.md) was independently reviewed before implementation.
All ten C0.3 source blobs above were fetched again and their SHA-256 values
matched before coding; Core46500, Conformancee52f and Console43309 remained
canonical at that observation. Both pagination contracts were read. This adds
no live API or native execution evidence. The additional pinned contract is:

| Repository/revision | File | SHA-256 |
| --- | --- | --- |
| aervium-conformance `e52f2fc4d4e013c36fecc42d7fe832369b982662` | [docs/testing/user-pagination-contract.md](https://github.com/gonz0w/aervium-conformance/blob/e52f2fc4d4e013c36fecc42d7fe832369b982662/docs/testing/user-pagination-contract.md) | `82987b3fbe797cae0e5b8778410e952c29bfeff28c112231d2c2466be85b64f8` |
