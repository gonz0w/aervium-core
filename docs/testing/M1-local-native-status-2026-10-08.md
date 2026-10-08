# M1 local native checkpoint status — 2026-10-08

FreeBSD's full checkpoint passes independent verification. OpenBSD failed in
`guest-sdk-tests-build`, produced no passing report and retained no command
failure receipt. Its cause remains unclassified; observed elapsed time alone
does not establish a timeout. The combined native checkpoint remains incomplete.

| Input | Frozen, maintainer-merged revision |
| --- | --- |
| Current Core | `ecfa8289e2b114f5d7381d8072525b57dfeeb70d`, merged [#59](https://github.com/gonz0w/bsdcloud-core/pull/59) |
| Conformance | `1f4563f0411e88c410e46335fca6b54cb3970651`, merged [#106](https://github.com/gonz0w/bsdcloud-conformance/pull/106) |
| Earlier Core for upgrade/rollback | `358c34b09c76031344c9ce579897ef0bab9cfef7` |

## Verified FreeBSD result

The [status receipt](M1-local-native-status-2026-10-08.json) preserves the complete
FreeBSD aggregate review: kernel/userland 15.1-RELEASE-p4, verified Go 1.27.1
archive, 426 current and 157 earlier Core ordinary outcomes, matching Core race
passes, and 68,276 Conformance passes with six explicit integration skips.
All 788 separate client/operator cases pass: SDK/audit 180, reset 60, isolation
181, recovery 77, unprivileged startup 170 and distinct-binary upgrade/rollback 120.
Public cleanup, private audit redaction and process/fixture removal pass.

Independent verification compared all 533 tracked files against Git blobs and
clean frozen checkouts (167 current Core, 251 Conformance, 115 earlier Core).
It required all 59/139/43 declared current Core/Conformance/earlier Core parent
tests, unique terminal outcomes and the exact six ordered operator inventories.
The report is 14,239,500 bytes, within the reviewed 32-MiB envelope. Its SHA-256,
source-manifest digest, module lock, image/package/toolchain and executable
hashes are retained in the receipt. The SDK lock includes reviewed Smithy v1.28.2.

The six Conformance skips are exactly five operator suites executed separately
and deferred performance. Local QEMU TCG on Darwin arm64 used four virtual CPUs
and 4096 MiB, with the unchanged 3600-second package and 4500-second command
deadlines. The report was published after VM teardown and unchanged-baseline
verification. Both OS baseline image hashes and removal of their private VM
directories were independently checked after the attempts. No hosted Actions
dispatch or AWS call was made.

## OpenBSD diagnostics correction

The guest exception handler previously printed an exception reason only for
`GateError`; other caught errors exposed only a phase. Host collection silently
discarded unavailable, malformed or unreachable command receipts. That leaves
this OpenBSD attempt without a supported cause classification.

The paired runner change emits a bounded, allowlisted phase/exception category
and optional numeric errno, with no exception message, argument, command, path
or raw output. Guest-execution failures retain a source-bound 0600 host receipt
even when `failure` is null. Guest and host diagnostics are separate; unavailable
details remain null rather than implying zero failures or a timeout. Strict
validation rejects malformed, oversized and unrecognized diagnostic values.
Failed execution still raises and cannot publish a passing native report.

Regression coverage exercises private exception arguments, parser/Unicode/OS/
memory/deadline failures, malicious diagnostic fields and missing, invalid,
oversized or unreachable command receipts. The maintainer reviews the correction
before a bounded OpenBSD diagnostic; no speculative SDK, CPU, assertion or
deadline change is proposed. Its eventual full checkpoint still needs independent
verification.

## Evidence boundaries

This FreeBSD result applies to the exact pair above. It does not qualify the
diagnostics/documentation commit, OpenBSD, a final release candidate or M1/C1/C2.
Earlier interrupted attempts retain their older sources and failed status.
Earlier CLI and extended-fuzz evidence is not transferred to the changed
Smithy/module/source revision. Final candidate client/fuzz/artifact qualification
and the deferred AWS reference/dedicated AMD64 performance gates remain open.
TCG correctness evidence cannot satisfy measured performance. OpenBSD race is
unsupported; FreeBSD arm64 remains cross-build only.

Only sanitized aggregate facts are committed. Private reports, source archives,
package caches, guest logs, fixture credentials and audit captures stay outside
Git. Hashes describe retrieved inputs and tested artifacts; they are not a signed
release attestation, complete SBOM or reproducible patched disk.
