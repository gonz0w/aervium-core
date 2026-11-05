# Execution boundary

Root [project policy](../../PROJECT.md) governs the combined repository. Core commands run at repository root; Console and Conformance commands run
in `console/` and `conformance/`. Root aggregate commands cover all three;
component-local commands do not establish combined acceptance.

This module owns executor admission, host restrictions and source/native execution. It applies to this repository under
[PROJECT.md](../../PROJECT.md). Owner and change authority: Cam (@gonz0w), through
the existing issue, policy-decision and review process. Its canonical path is
`docs/policy/execution.md`; local bytes are bound by the containing consumer
revision. The sole selection record, [policy.toml](../../policy.toml), records
prerequisites and declared conflicts. Compatible local obligations apply together.

Source: local project policy and the explicit owner decisions below. Commands
and inline repository paths remain relative to the repository root.

Verification: Establish executor availability and explicit authority before a check; preserve unavailable evidence.

## Current execution boundary

Owner decision, 2026-10-31, recorded in [issue #332](https://github.com/gonz0w/aervium-core/issues/332#issuecomment-6546240036):
check execution follows the affected contract. This standing rule supersedes the
blanket BSD-only restriction for portable checks previously selected here from
[the earlier LAB direction](https://github.com/gonz0w/suite-standards/issues/33).
It replaces that active host restriction; it does not renew a historical exception.

Portable documentation, metadata, provenance, source-consistency, syntax, lint
and secret checks may run on already permitted development hosts. Inspect the
actual command and its child effects before execution; a composite command that
runs product or OS-dependent work is not a portable source check. OS-dependent
behavior and integration use the affected target OS. Release qualification uses
the declared support matrix. Documentation-only edits do not trigger unrelated
native qualification; semantic effects, rather than filename alone, select checks.

Existing product targets, executor trust/isolation, native/VM/service/credential,
signing, CI, hook and merge/publication gates remain binding. This rule admits no
new executor, runner, VM, installation, service or credential. Required checks and
executable selectors stay unchanged; prose does not implement a narrower selector,
waive a composite gate or turn an unavailable required result into a pass.
Stop affected execution or integration when its required input, authority or gate
is unavailable. Apply the same boundary to the lead and every configured role.

Historical approvals remain expired and historical results keep their original
scope. Preserve failed and unavailable evidence, current ownership and attempt
limits. This decision grants no product, native or runtime-routing acceptance.

The workflow publication/enablement and native limits in [hold #319](https://github.com/gonz0w/aervium-core/issues/319)
remain binding; only its blanket portable-check host restriction is superseded.

Combined source preparation retains [Core #319](https://github.com/gonz0w/aervium-core/issues/319),
[Console #40](https://github.com/gonz0w/aervium-console/issues/40), and
[Conformance #146](https://github.com/gonz0w/aervium-conformance/issues/146).
No consolidation command activates their workflows, starts an executor or closes
native/browser/reference/performance/release acceptance.
