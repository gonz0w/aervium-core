# M1 patched candidate artifact review — 2026-10-09

The [dated receipt](M1-artifact-review-2026-10-09.json) reviews exact merged Core
`5a92996`, Conformance `d6755fb` and security-only earlier Core `61e714e` for the
selected local Go 1.27.2 qualification. All 619 tracked files match clean exact
Git blobs. Host executable metadata names the exact merged revisions with
`vcs.modified=false`; binary/source/archive/module hashes are recorded.

Core links no third-party runtime modules. The client workflow links ten
AWS/Smithy modules, including Smithy v1.28.2 and credentials v1.20.6. All fourteen
non-root modules in the selected graph have verified module/go.mod sums and
Apache-2.0 license files. IMDS, signin, SSO and SSOOIDC remain unlinked; retrieving
their source archives for review enables no discovery provider. Candidate locks
remain unchanged and module-cache verification passes.

Pinned govulncheck v1.8.0 source/symbol scans of both candidates with Go 1.27.2
return zero reachable findings against `https://vuln.go.dev`, database timestamp
`2026-10-08T22:31:09Z`. This dated result does not clear every development tool,
OS package or the separate CLI distribution.

The CLI 2.37.7 ZIP/signature/public key/notices retain approved hashes. Its
signature, all 65 native ELF member hashes and 7,590 non-directory ZIP members
reverify without installing or executing the artifact during this review. The
OSV query of nineteen exact Python/build entries finds no new advisory IDs;
five distinct urllib3 advisories remain unresolved, with IDs/aliases in the
receipt. Native/vendored provenance and complete license coverage remain open.

Maintainer approval in [#94](https://github.com/gonz0w/bsdcloud-conformance/pull/94)
continues to cover only unchanged private use in the qualified disposable,
endpoint-only VM with verified TLS, explicit static fixture credentials, bounded
commands/output/resources and cleanup. There is no host installation,
redistribution or live AWS approval. [The local readiness record](../testing/M1-local-qualification-2026-10-09.md)
links separate native/fuzz/client execution and personal testing gates. No AWS
call or measured performance run occurred; M1 and C1/C2 acceptance stay open.
