# M1 patched local developer qualification — 2026-10-09

The selected merged Go 1.27.2 pair completes the planned local qualification:
Core `5a92996215e3ee5371206a87c87c5547f5bc9cdf` and Conformance
`d6755fb25f7c5937afcae13a2a82acc28c340704`. [The aggregate receipt](M1-patched-local-qualification-2026-10-09.json)
binds every result to those exact sources. Maintainer evidence review and personal
testing remain the next gates; automation does not record personal acceptance.

| Evidence | Result |
| --- | --- |
| [Both native BSD lanes](M1-patched-native-evidence-2026-10-09.md) | Per OS: 427 current/426 earlier Core passes, all 68,282 SDK outcomes and 788 client/operator passes; FreeBSD races pass |
| [Extended fuzz](M1-release-fuzz-evidence-2026-10-09.md) | All eleven targets; at least 600 actual mutation seconds each |
| Offline CLI/SDK workflows | 63 cases, 28 isolation controls and all four real 900-second expirations pass; public/fixture/forward/VM cleanup verified |
| Patched host guide demonstration | 180 SDK/operator/audit cases, strict TLS health and wrong-hostname/untrusted-CA rejection pass |
| Runtime/artifact review | Exact source/binary/module/license provenance; dated zero-reachable runtime scans; unchanged CLI exception retained |

Conformance's companion evidence records the complete CLI/SDK receipt, dated
artifact inventory and [personal testing guide](https://github.com/gonz0w/bsdcloud-conformance/blob/d6755fb25f7c5937afcae13a2a82acc28c340704/docs/testing/maintainer-local-testing.md).
The aggregate maps all ten PRD requirement families to the implemented component,
public SDK/raw GET/POST, operator, client and fuzz evidence. All 23 scoped IAM/STS
operations have implementation and local test coverage; this does not assert
every AWS input/interleaving or observed AWS equivalence.

Historical source pairs and failed attempts remain separate. The first current
OpenBSD preparation attempt failed before product tests; the fresh unchanged
retry passes. All qualification workloads ran sequentially. Evidence-only
documentation merges require foundation checks, not another full qualification.
Refresh deliberately for changed product/harness/compiler code or a new candidate.

AWS-specific work, setup and live comparison remain deferred until local
completion, personal maintainer testing and an explicit decision to resume.
Dedicated native AMD64 measured performance is separately deferred; QEMU TCG
cannot satisfy it. The existing CLI 2.37.7 private isolated-use exception remains
limited to Conformance #94, including unresolved urllib3 advisories and native/
vendored provenance gaps. No live AWS call or hosted BSD dispatch ran.

M1 is still the active milestone. This completes the selected C0 local developer
qualification and supplies a preview for personal testing; it does not close
M1, claim released C1/C2 compatibility, qualify persistence/production or start
a new product milestone without an approved design.
