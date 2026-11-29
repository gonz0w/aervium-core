# PostgreSQL 18.7 source refresh for the FreeBSD descriptor campaign

**Review state:** installed PostgreSQL 18.7 verification passed on the
verification-only guest. The refreshed signed descriptor binding is ready for
review. The later #322 input drift and p5/p7 entry mismatch are corrected in
the new source/build binding below. Native descriptor validation remains pending.

## Trigger

The sole approved campaign for [Core PR #392](https://github.com/gonz0w/aervium-core/pull/392)
booted the disposable guest, updated it to matching FreeBSD 15.1-RELEASE-p7
kernel and userland, and passed archive and installed-library checks. The
final full package audit at 2026-11-29T15:57:38Z exited 1 with two findings
in two packages, `postgresql18-client-18.6` and `postgresql18-server-18.6`.
The exact descriptor binary was never staged or executed. All six cases were
NOT_RUN. Independent teardown confirmed no owned VM or SSH process, closed
loopback transport, removed temporary authentication, unchanged baseline
and unchanged source and artifact.

The final audit used VuXML SHA-256
`0461d9c8a7a961d347eeea7638bff463074478e80f7bdaeddc7231900b679329`.
Private worker receipt SHA-256
`98e092621475c8cb0fff4c8f1eaf285174530a47ca78375244626fe94d74ab29`.
Private campaign receipt SHA-256
`ce6faa641e079eb4c2107b0bb0a30ce62684421292b8cae309c845143f4e890d`.

## Source selection and rejected substitute

[FreeBSD VuXML](https://vuxml.freebsd.org/freebsd/1a672925-de93-11f1-9824-6cc21735f730.html)
lists both 18.x packages below 18.7 as affected.
[PostgreSQL 18.7](https://www.postgresql.org/docs/18/release-18-7.html) is the
upstream correction. The [18.7 source lock](../milestones/M2-bootstrap-control-plane/dependency-postgresql-18.7-source-lock.json)
pins the exact FreeBSD Ports commit and tree, the 18.7 source archive, and the
selected recipe files, including the shared PostgreSQL 19 port makefile used
by the 18.7 port. The downloaded 23,155,657-byte upstream archive matched
Ports `distinfo` by size and SHA-256.

The two stock FreeBSD/amd64 18.7 archive manifests were read locally as data.
The stock client switches from libedit to readline and adds gettext and
Zstandard; the stock server adds gettext, LLVM, XML, LZ4 and Zstandard.
These are different packages from the admitted custom runtime. Their hashes
and manifest comparison in the source lock are rejection evidence only.
Stock or unbuilt custom package hashes cannot stand in for installed evidence.

## Custom build results

The approved build-only session ran on a disposable FreeBSD/amd64 guest.
The installed kernel, running kernel and userland all matched
`15.1-RELEASE-p7`. Both archives were compiled from the pinned Ports tree
and 18.7 source archive. The guest installed each package with rc scripts
disabled for manifest inspection. Independent archive reads and SHA-256
checks confirmed the exact client and server manifests, versions, options
and dependencies. The source copyright file was byte-identical to 18.6.

| Package | Archive bytes | SHA-256 |
| --- | ---: | --- |
| `postgresql18-client-18.7.pkg` | 3,065,356 | `bc580f1c4889418ff4f8c0441e8a3b215e3b6735adcb0f203257380d134ee8fc` |
| `postgresql18-server-18.7.pkg` | 4,682,047 | `2224f8cc7c8e9cf8e61f7abc46cfb07329e64f941dd3430fd11fe6083be28678` |

After package collection, the removal dry-run returned a leading
`Updating database digests format: .. done` status line. The existing
strict parser refused the unexpected line before any removal. An offline
comparison confirmed that the remaining output contains exactly the 36
planned name/version pairs. The final installed executable and library
capture and clean package audit were NOT_RUN. The campaign did not pass
its verification phase. The guest stopped, and independent checks
confirmed retired processes, a closed loopback endpoint, removed temporary
authentication, and unchanged inputs and baseline.

Build worker receipt SHA-256
`87cf74b1369fc4b0d3a070e47d690a6b2d61ded5c135e80fbacbc9a86212fe32`.
Build campaign receipt SHA-256
`21f5add40f54427a3f4cf87f020697a63df18e1d92097fd8a256f79d6c9342fd`.
PostgreSQL was not started. All descriptor cases remain NOT_RUN.

## Installed runtime verification

The first verification-only guest accepted the rotated SSH key, then a banner
exchange timeout stopped the session before package installation. Cleanup and
archive custody passed. The approved retry used bounded replay solely for that
pre-command handshake failure. It confirmed matching FreeBSD kernel, userland
and amd64 ABI, installed the two retained PostgreSQL archives with pinned ICU
and libedit, verified the package set and installed manifests, and passed package
dependency and checksum checks. The guest ran no compiler or PostgreSQL service.

The [proposed runtime receipt](../milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json)
records 6 installed executable hashes, 19
resolved loader entries, and the final audit over 504
installed packages. The audit fetched VuXML at `2026-11-29T18:37:15Z`
and exited zero with no findings. The executable hashes were independently
matched against the retained archives. Teardown and input custody passed.

## Refreshed descriptor binding

Descriptor preparation selects the verified 18.7 runtime receipt for the
package archives, executable hashes and linked-library checks. Prepare, packet
measurement and full collection still use the historical runtime receipt. The
[runtime receipt](../milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json)
is now a required input in the [descriptor pin](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json).

Signed source `6a9b6dddc9ce9745a5f83cb0d42b6b1a6f7257f0` was built twice for FreeBSD/amd64
with CGO disabled using independently created caches and the authenticated Go
1.27.4 toolchain. Both candidate manifests and binaries matched byte for byte.
The artifact is 10,167,145 bytes with SHA-256
`28eea19c3ebeefa18b99f2243318029b9f78db88546e9ccf63179df7e0d28b8c`, identical to the previous artifact. The new pin
binds 211 source inputs, including the runtime receipt and its selector.
The original guest invocation and success criteria retain their scope. This
binding is historical after the later #322 compiled-test cleanup change; its
211-input inventory no longer matches that descendant's complete source.

Retain the signed source anchor and its final reviewed descendant together so
future preboot verification can check Git ancestry and archived source bytes.
The existing descriptor case results remain NOT_RUN. A fresh native attempt
requires separate approval after maintainer review and integration.

## Descriptor readiness correction

The current source selects only `15.1-RELEASE-p7`, matching the verified runtime
receipt, through the actual existing `kern.osrelease` syscall. A portable exact
release predicate rejects older/newer/other/malformed versions and errors even
with the expected release. Root, environment, unjailed status, layout, stdio,
descriptor ownership, deadlines, case output and cleanup predicates are unchanged.
The Test Design and measurement plan carry this exact proposed profile; no native
case has run under it.

A compiled-test drift regression changes an additional selected Go test input
after pinning it and requires refusal before signature/custody or guest calls.
The refreshed signed source must include that regression, the p7 predicate and
the #322 cleanup repair in two independent offline builds and a descendant pin.
Keep earlier source/artifact and failed-check evidence at their original scope.
Runner 22 stays offline and descriptor validation stays NOT_RUN during preparation.

## Refreshed p7 source and build evidence

Signed source anchor `dae851bd8b23f6060fcfdfbb25f2049372d0433d` contains the exact p7 correction and the
#322 cleanup fix. Two independent fresh-cache offline compile-only builds with
the authenticated Go 1.27.4 toolchain produced identical candidate manifests and
FreeBSD/amd64 binaries: 10,187,607 bytes, SHA-256
`9b68e8601d2840f91d4f805fc329588fb99c5890dfd71afc7f2040ddf3c3a7b7`.
The refreshed descendant pin covers all 211 selected inputs, including both
changed FD test files, the compiled child-worker test, the new drift regression,
the measurement plan/Test Design and the verified 18.7 runtime receipt. All
current source hashes match. The prior `6a9b6ddd`/`edc2d193` binding remains
historical; none of its evidence is relabeled as execution of this candidate.

The release regression first failed against the old p5 predicate, then passed
ordinary and race runs with exact p7. All nine focused portable FD regressions,
three-component source/lint/secrets checks and normal signed/DCO hooks passed.
A static vulnerability scan of the new binary found no vulnerabilities.
Separate source review found no actionable findings; final pin/evidence review
and required provider checks apply to the descendant. The successful provider
run 46303280249 belongs to `8eff49f`, before this correction. New-head provider
checks remain pending while runner 22 stays offline. Maintainer review/integration
and a separate exact action-time decision still precede descriptor execution.
All six descriptor cases remain NOT_RUN; no guest or PostgreSQL was started.

## Descriptor pin after the final-source-join fixture repair

Required run 46314340859 on `4d19d86` passed PR title and DCO. Hygiene
failed in the ordinary final-source-join test. Delaying completion of the
first command write reproduced the reported exchange error on the host.
The CI log did not capture the order of the write commit and reply.
Removing the test's reply-observation barrier reproduced the failure in
both the normal and cancellation cases. With the barrier in place, the
focused ordinary group passed five runs and the final-source group passed
two runs under the race detector. The full child-worker test group also
passed on the host.

Signed source `00f370a3924b0da015ff22eee7d5577d8934fcf3` includes the
fixture repair. Two offline, fresh-cache Go 1.27.4 builds produced identical
manifests and FreeBSD/amd64 binaries of 10,189,161 bytes, SHA-256
`38cdfb4f20b36cb8e0b47892aeacf404e8674c0ec9e99b444145e1afcf31d3ef`.
The descendant pin binds all 211 inputs. Only the compiled child-worker test
changed in that inventory. The static binary scan reported no vulnerabilities.
The required checks still need to run on the new PR head. Runner 22 stays
offline and all six descriptor cases remain NOT_RUN.
