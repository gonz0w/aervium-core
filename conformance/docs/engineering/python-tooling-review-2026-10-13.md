# Conformance Python tooling reachability inventory — 2026-10-13

Status: Inventory submitted for maintainer review under
[Conformance #133](https://github.com/gonz0w/aervium-conformance/issues/133),
parent [Core #76](https://github.com/gonz0w/aervium-core/issues/76).
[This repository's receipt](../testing/python-tooling-review-2026-10-13.json).
[Coordinated proposed disposition](https://github.com/gonz0w/aervium-core/blob/747b8b7f95914ad8bb57a8b347a7f0bb4b138417/docs/engineering/python-tooling-review-2026-10-13.md)
and [shared conservative import graph](https://github.com/gonz0w/aervium-core/blob/747b8b7f95914ad8bb57a8b347a7f0bb4b138417/docs/testing/python-tooling-import-graph-2026-10-13.json)
are bound to the signed Core candidate, not assumed admitted by this inventory.

## Observable inventory

| Boundary | Observed result | Remaining limitation |
| --- | --- | --- |
| Development and existing CI-cache venv | Python 3.14.7, PyYAML 6.0.3, pip 26.2.1; exact binary/framework/module and RECORD hashes | macOS ARM64 observations only; not all platforms or future caches |
| Parser archive | All 23 PyYAML wheel files match the existing admitted hash in both contexts | No new wheel/pin/dependency |
| Installer archive | All 475 files match the observed interpreter ensurepip bundle, excluding generated RECORD | Vendor WHEEL/METADATA differ from official whole wheel; all code/notice files match; provenance difference retained |
| Owned Python | 21 tracked files, 20 dynamic loading/exec operations, all module/subprocess sites recorded | Fixed local target review, not arbitrary runtime import/confinement proof |
| Foundation import lane | 65 existing tests pass; 265 observed module names; no poplib/imaplib import | Temporary uninstalled audit hook and inheriting children; separately reviewed vendor startup and ordinary checks |

The shared overapproximation includes optional stdlib/installer/parser branches:
806 nodes, 49 hashed native-extension leaves and no POP/IMAP node. Attribute
symbols, the known local dynamic namespace and optional transitive declarations
are recorded separately; missing optional packages are not qualified by sampling. Source
closure stops at native extensions; import-event sampling cannot qualify all C
internals, preloaded modules, replaced child environments or unexecuted workflows.

Repository/YAML/JSON/commit inputs, declared paths, pinned HTTP(S) artifacts and
subprocess/loopback reports flow through the reviewed parser and process boundaries.
No audited caller hands input to a POP3/IMAP command builder. HTTP/email metadata
parsing does not establish a mail-client command path. Fixed source loaders do not
choose modules from customer/operator fields; future loaders/plugins need review.

The subprocess boundary also includes the offline Linux CLI image, guest Python, signed AWS CLI 2.37.7 bundle and public Go SDK executable. Their declared artifact pins/historical receipts are separate from this selected macOS import proof; no guest, CLI, browser, public/runtime/native/resource or AWS reference qualification runs here. Fixed cli-vm/cli-guest/operator/selector loader paths and embedded guest script imports are inventoried.

## Advisory and disposition boundary

The [PSF advisory](https://mail.python.org/archives/list/security-announce%40python.org/message/CBFBOWVGGUJFSGITQCCBZS4GEYYZ7ZNE/)
and [CPython decision](https://github.com/python/cpython/pull/143924) remain visible.
Installed poplib/imaplib bytes match immutable v3.14.7 source. The coordinated
memory-only POP exercise still emits injected CRLF; the interpreter is not claimed
fixed. A selected IMAP argument rejection is not complete API/version qualification.

Propose retaining the named owner-controlled paths pending coordinated maintainer
review. Do not add mail-command construction under this disposition. Re-audit on
interpreter/framework/stdlib, package/installer/native-extension, site/`.pth`, source/
loader, artifact transport, input-flow or platform changes. Bare Homebrew Python
has inventoried vendor startup/global paths; these remain owner-controlled trust
boundaries. No blanket scanner ignore or new interpreter minor/pin is proposed.

The first instrumented Conformance attempt failed because the sandbox denied existing mocked-fixture ps/process inspection and loopback binding. It attempted no POP/IMAP import. The unchanged fixture lane passed with those permissions; retain the failed log hash and separate successful result. No real VM or service was started.

## Verification and remaining acceptance

Required ordinary `make check lint test secrets` and exact signed-head CI are linked
in the open PR. The instrumented lane is separate from normal checks; a deliberate
POP import verifies the temporary guard rejects before execution. No hook is
installed into ordinary tools or CI, and no workflow or service is enabled.

This submits the bounded repository inventory to Core #76; it does not close that
broader review or qualify native builders, hosted anyvm/guest/CLI dependency graphs,
actual HBA/OS/VM/resource/runtime or release gates. Historical Python/Expat failures
and native/tool receipts retain their candidates. AWS work and dedicated native
AMD64 measured performance remain deferred. All product sources, tool versions,
locks, workflows, scanner policies and historical evidence remain unchanged.
