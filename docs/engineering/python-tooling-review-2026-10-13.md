# Python tooling advisory review — 2026-10-13

Status: **Proposed bounded disposition; maintainer review required.**
Coordinating [Core #76](https://github.com/gonz0w/aervium-core/issues/76), with
[Conformance #133](https://github.com/gonz0w/aervium-conformance/issues/133) and
[Console #22](https://github.com/gonz0w/aervium-console/issues/22).
[Source/artifact receipt](../testing/python-tooling-review-2026-10-13.json) and
[conservative import graph](../testing/python-tooling-import-graph-2026-10-13.json).
The PostgreSQL runtime admission and all native qualification remain separate.

## Advisory and installed-source observations

The [PSF POP3 announcement](https://mail.python.org/archives/list/security-announce%40python.org/message/CBFBOWVGGUJFSGITQCCBZS4GEYYZ7ZNE/)
and [FreeBSD VuXML](https://vuxml.freebsd.org/freebsd/6d3488ae-2e0f-11f1-88c7-00a098b42aeb.html)
identify CVE-2025-15367 in user-controlled POP3 command construction. The
[upstream change](https://github.com/python/cpython/pull/143924) landed on main;
its January decision deferred backports because of compatibility concerns. This
is not evidence that a newer 3.14 patch fixes the installed artifact. Keep the
finding visible and verify actual source/artifacts before proposing another pin.

Installed `poplib.py` and `imaplib.py` match immutable CPython v3.14.7 commit
`823f0323ee6ec1402088b73bce1a38473cac36dc` byte-for-byte. An isolated in-memory
sink confirms that this POP3 implementation emits an embedded CRLF command.
It constructs no POP3 connection, uses no account/credentials and performs no
network call. Thus the interpreter is **not claimed fixed**.

The [PSF IMAP announcement](https://mail.python.org/archives/list/security-announce%40python.org/thread/DD7C7JZJYTBXMDOWKCEIEBJLBRU64OMR/)
and [upstream IMAP change](https://github.com/python/cpython/pull/143922) are
recorded separately for CVE-2025-15366. This installed source rejects the tested
CRLF argument in a memory-only IMAP command exercise. That selected argument
check is not a complete IMAP API, vendor-version or native guest qualification.
Inherited guest findings are not resolved by this host observation.

## Selected interpreter and imported tooling artifacts

All three pins remain Python **3.14.7**. Capture the actual bare Homebrew
interpreter and each repository's development and existing macOS ARM64 CI-cache
venv: six venv contexts, all on the same base interpreter. The receipt records
base executable/framework/mail-source hashes, platform, venv isolation, installed
RECORD verification, parser/native-extension and tool/archive pins. No package,
interpreter, workflow, runtime dependency or persistent configuration changes.

| Boundary | Observed artifact and verification | Limitation |
| --- | --- | --- |
| Bare host/bootstrap/cache/selector/DCO | CPython 3.14.7; exact executable and startup source hashes | Homebrew `sitecustomize` adjusts paths. User-site enabled but directory absent; global packages inventoried. Owner-controlled environment/startup remains trusted. |
| Six development/CI venvs | CPython 3.14.7; user/system sites disabled; no extra `.pth` files | Exact observed environments, not every advertised platform or future cache |
| PyYAML | 6.0.3, existing hash-admitted cp314 macOS ARM64 wheel; 23 wheel files match all six installs | Other platform wheels are declared pins, not new executions |
| pip | 26.2.1, observed interpreter `ensurepip` bundle; 475 installed files match it, excluding generated RECORD | Installer version is observed, not an added project pin; vendor metadata rebuild is not build-qualified |
| pip independent comparison | All code/notice files match official PyPI and CPython-bundled wheel | WHEEL generator and METADATA format/Import-Name differ in Homebrew's bundle. Preserve mismatch, hashes and field review; no whole-wheel identity claim. |
| Non-Python tool invocations | Existing pinned actionlint/ShellCheck/Gitleaks, Git/Go/SSH/QEMU and public SDK/client boundaries | Separate executables are not proved by a Python import trace |

The initial whole-pip-wheel comparison rejected those two metadata differences.
The evidence records both archives and the observed vendor bundle. Code equality
and installed RECORD checks do not erase the metadata/provenance distinction.
Homebrew startup imports os/re/site/sys and changes prefix/site paths; its bytes
and global distributions are captured separately. New user/global site content,
`.pth` hooks, loader targets or installer metadata invalidate this disposition's
scope and require review.

## Source, transitive import and input reachability

| Repository | Tracked Python sources | Dynamic load/exec operations | Instrumented fixture observations |
| --- | --- | --- | --- |
| Core | 18, including native schema verifier | 12, fixed source/test loader operations | 68 existing tests pass; 253 observed module names, no POP/IMAP import |
| Conformance | 21, including offline client/guest helpers | 20, fixed source/test loader operations | 65 existing tests pass with required loopback/process-inspection permissions; 265 observed names, no POP/IMAP import |
| Console | 7, foundation only | 2, test loader operations | 16 existing tests pass; 221 observed names, no POP/IMAP import |

Parse all tracked Python declarations and parsable literal scripts, then resolve
stdlib/site-package source imports conservatively, including optional branches.
The shared graph has 806 nodes and hashes 49 native-extension leaves; it contains
no poplib/imaplib node. Its thirteen unresolved roots/symbols are ordinary imported
attributes and the separately inventoried local `operator_audit` namespace,
not evidence of executed external modules. Each node also retains its unresolved
transitive symbols and optional/unavailable imports (2458 declarations, mostly
attributes and compatibility/type/extra packages). Those optional paths are not
qualified by this selected installed-package inventory. Native extensions and arbitrary
runtime import mechanisms are not proved by AST traversal.

Inspect the actual dynamic sites: Core's local BSD launcher loads its fixed
`tools/native-evidence.py`, and focused selection loads `tools/ci-profile.py`.
Conformance loads fixed cli-vm/cli-guest/ci-profile/operator helpers and test
fixtures. Console has only its local selector test loader. Those targets' source
hashes are inventoried. Operator/customer fields do not select Python module paths
or feed exec/eval in these reviewed paths. Future generic plugins/loaders require
new review; a source hash does not grant native executable authority.

Current data inputs are repository/YAML/JSON/commit metadata, fixed artifact
HTTP(S) downloads, declared local paths and subprocess/loopback public API reports.
The audited call chains use YAML safe loading, JSON, hashing, subprocess framing,
HTTP/TLS and metadata parsing. Email header parsing in dependencies is not a POP3
or IMAP client command call. Reviewed URL handlers supply no POP/IMAP transport.
No audited caller transfers these inputs to the vulnerable mail-command sink.
This is a bounded path analysis, not a claim that all hostile inputs or other
Python advisories are safe.

A temporary, uninstalled sitecustomize audit hook observes import events in the
fixture lane and inheriting Python subprocesses; it rejects attempted POP/IMAP
imports. A separate intentional POP import confirms the hook fails before module
execution. The hook replaces vendor startup in that lane; vendor startup is
separately source-audited and ordinary foundation checks run without the hook.
Preloaded modules, native C internals, replaced child environments and unexecuted
operator/native/network workflows are outside this sampling proof. No hook or
scanner suppression is installed into ordinary tools or CI.

## Proposed disposition and review invalidation

Retain the existing 3.14.7 pin for the named owner-controlled macOS development/CI
paths while requiring maintainer review of this bounded non-reachability argument.
Do not use this interpreter for untrusted POP3/IMAP command construction or add a
mail integration under this disposition. No blind minor upgrade, blanket advisory
ignore, automated risk acceptance or product-runtime waiver is proposed.

Re-audit on interpreter/framework/stdlib bytes, parser or installer artifacts,
startup/site/`.pth` content, source/import/loader targets, artifact transport,
public/operator input flow or selected platform changes. Keep the private-runner
owner-authored candidate guard, existing pins and required checks. A trusted-root
or maintainer account can change these paths; this review provides no OS sandbox
or protection against malicious owner/root restoration of changed files.

## Unfinished native and delegated boundaries

Historical inherited FreeBSD Python 3.12.14/Expat 2.8.4 failures and the earlier
remove/reinstall observations retain their exact candidates. No VM boots, package
audit/upgrades/removal, native helper launch or refreshed SQL/ABI/profile/resource
case runs here. The hosted anyvm helper remains separately digest-gated; attempted
source retrieval at the two pinned action paths was unavailable and is recorded.
Do not infer foreign-helper import closure from the local graph.

Conformance's offline Linux CLI image, guest Python and signed AWS CLI 2.37.7
bundle have their existing artifact and historical qualification receipts. Their
runtime/import graphs were not freshly executed or requalified here. Public Go
SDK executable invocation is a separate process boundary. These are not live AWS
reference results; no AWS credentials/account setup or calls are authorized.

Core #76 remains open through coordinated review and these unresolved delegated/
platform/provenance boundaries. Before resumed native entry, separately review
inherited builder/interpreter/Expat upkeep and exact fresh package/helper/CLI
inventories, then run the relevant source and teardown qualification. This host
disposition cannot clear that native gate. AWS comparison and dedicated native
AMD64 measured performance stay deferred.

## Candidate verification and retained limitations

Follow-up [delegated-source review](../testing/native-builder-source-review-2026-10-13.md)
locates the release asset that was absent from the action trees and records its
matching digest/source plus the post-execution verification limitation. The
[catalog-only upkeep proposal](native-builder-upkeep-v1.md) and
[planned Test Design](native-builder-upkeep-test-design-v1.md) do not change this
dated receipt or qualify full guest/hosted/CLI paths. Live review status remains
in Core #76.

Run required `make check lint test secrets` normally in each repository. These
are documentation/receipt changes; existing selectors retain foundation checks,
with no extra full Go, native, browser, performance or paid run. Required exact-
head checks and verified signatures/DCO are linked in each open PR.

Preserve Conformance's initial instrumented attempt: sandbox denied ps and
loopback bind in existing mocked fixtures, with no mail import. The unchanged
fixture lane passed after those permissions were granted. Preserve pip archive
comparison failure and hosted-helper retrieval limits. Logs remain private;
committed receipts contain hashes, fixed scope/result fields and module names,
not credentials, private process inventories or raw operator responses.
