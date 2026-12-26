# Descriptor candidate built with Go 1.27.5

[Core #302](https://github.com/gonz0w/aervium-core/issues/302) supplies the
descriptor prerequisite for [schema validation #110](https://github.com/gonz0w/aervium-core/issues/110).
The [p7 candidate](https://github.com/gonz0w/aervium-core/blob/5c0051bb83e66e498801139b632db10a19d1403e/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
later [failed at entry](M2-fd-entry-2026-12-26.md). All six native cases
remain **NOT_RUN**. The following evidence describes the original build.

## What changed

The [previous candidate](https://github.com/gonz0w/aervium-core/blob/254344db9fb54d1be67597ada92462b31c5fe3d4/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
still matches the archived bytes of its signed source. Its Go 1.27.4 profile
fails the current compiler check. Fifteen of its 211 inputs changed, including
the toolchain, host checks, installed worker binding, child tests and durable
configuration helpers. The new graph adds the installed worker receipt test.
The descriptor cases, guest arguments, expected output, target and build flags
are unchanged. Preserve the earlier failures and their original evidence.

## How to check the build

Use the signed source commit `8877db5086d54b4fabe9057fa134d86d575775df`
and the [build procedure](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md#independent-source-and-build-authority).
Keep the two output directories outside the checkout. An initial in-tree
attempt stopped before compilation because Git could not archive the generated
test main as tracked source. No artifact from that attempt was used.

Two offline builds with separate fresh caches authenticated the Darwin/arm64
Go archive and 15,674 installed files before and after compilation. Both
verified 212 inputs against the signed Git archive. The generated test main,
complete JSON records and FreeBSD/amd64 binaries matched byte for byte.
The committed JSON wraps long digests and parses to the same object.

| Output | SHA-256 |
| --- | --- |
| Each builder JSON record | `4a565ae0a34add78853653bd428529bb301732cc3f24ed52cd19afca67bb2622` |
| Formatted candidate | `1ecbfda100ebc94823416d3de31c1a8ce9d40f3f2fa338c44032d3de6d9ec715` |
| Each 10,199,117-byte binary | `41e1eb07c9d89709dedd3fcf39ab58217365ff8ef0f90a38290e74f407d49d44` |

The nine host descriptor tests and six schema plan tests passed.
The pinned govulncheck v1.11.0 binary scan reported no vulnerabilities.
No FreeBSD executable ran.

## What still blocks acceptance

Preserve the signed source in the qualification history. Before any native
attempt, verify its ancestry and signature, the complete input inventory and
the artifact against the final checkout. Reconcile containment and cleanup
evidence and obtain separate review and explicit authorization for the exact
single attempt. This build does not approve a VM or resolve prior cleanup.

Even a successful descriptor run leaves the entry, SSH and loader profile,
two independent installations, complete catalogs for both peers, resource
limits and confirmed teardown to qualify. The catalog baseline remains null.
[Operator acceptance #111](https://github.com/gonz0w/aervium-core/issues/111)
still requires comparison against the accepted installation manifest.
