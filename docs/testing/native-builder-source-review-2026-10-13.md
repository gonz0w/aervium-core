# Native builder entry source review — 2026-10-13

Status: **Source-only review supporting the proposed upkeep contract.**
[Core #76](https://github.com/gonz0w/aervium-core/issues/76),
[structured receipt](native-builder-source-review-2026-10-13.json),
[upkeep contract](../engineering/native-builder-upkeep-v1.md) and
[planned Test Design](../engineering/native-builder-upkeep-test-design-v1.md).
No VM/action/helper import, package mutation, database or AWS execution occurred.

## Reviewed source and corrected retrieval boundary

The previous Python receipt preserves failed attempts to find `anyvm.py` inside
the pinned vmactions repositories. Complete immutable action trees contain no
Python files: FreeBSD 5086 tree objects, OpenBSD 5054. Their pinned Node entrypoints
download the helper as a release asset instead of carrying it in those trees.
The exact action/configuration/owned-controller source hashes are in the receipt.

| Input | Exact source |
| --- | --- |
| FreeBSD action | [c46abacb49f09938ca4e1702d15d836285d694cc](https://github.com/vmactions/freebsd-vm/tree/c46abacb49f09938ca4e1702d15d836285d694cc); 15.1 config selects builder 2.2.8 / anyvm 0.7.2 |
| OpenBSD action | [5f7b2c933b8846a138361d6843c52af4bef5d945](https://github.com/vmactions/openbsd-vm/tree/5f7b2c933b8846a138361d6843c52af4bef5d945); 7.9 config selects builder 2.1.0 / anyvm 0.7.2 |
| anyvm release | [v0.7.2 asset](https://github.com/anyvm-org/anyvm/releases/tag/v0.7.2), 618865 bytes, 12701 source lines |
| Immutable helper source | [8324bc7601ad38dd47b634cb3e08a8f07ebd2232](https://github.com/anyvm-org/anyvm/blob/8324bc7601ad38dd47b634cb3e08a8f07ebd2232/anyvm.py), byte-identical to downloaded asset |

Asset digest, GitHub asset metadata digest and Core's existing `ANYVM_SHA` all
equal `40a16e846bc07030759936d792343e770acdeb14d4c9991af7409648661a650d`.
The upstream source commit is not signature-verified by GitHub. Digest/source
agreement is identity evidence, not publisher signature, build attestation or
execution/reachability qualification. No vendor script is imported or executed
to collect this record; use byte hashes and AST parsing only.

## Static Python and delegated execution observations

AST inspection records 55 import declarations / 41 unique module roots and
69 selected subprocess/os/URL call sites. One additional `runpy.run_path` dispatch
accepts `script_path` under `--internal-run-python`: the implementation accepts
that command-line mode even though its documentation describes frozen-build use.
This is a dynamic script boundary, not a closed stdlib-only execution graph.
No direct POP/IMAP import, `exec`, `eval`, `__import__` or importlib call occurs in
this source. An absence of those spellings is not complete arbitrary-input or
native-code proof.

Thirty-seven roots map into the earlier exact macOS 3.14.7 graph. Conservative
traversal is recorded separately in this receipt, without rewriting that historical
graph. Python 2 compatibility roots `urllib2`/`urlparse`, optional Windows `certifi`
and legacy `distutils.spawn` do not map. The helper also uses ctypes/native
libraries, HTTP(S)/proxy/redirect handling, archives, guest commands and external
QEMU/SSH/tar/rsync/install tools. Those executed dependencies are not proved by a
Python AST or a macOS graph; hosted Ubuntu's interpreter/site/package graph was
not freshly collected. No complete hosted import closure is claimed.

Two AST sites request shell execution: a Windows launcher with `shell=IS_WINDOWS`
and the fixed `command -v sudo` probe with `shell=True` in the sys-nfs path. Other
subprocess argument construction and remote commands remain distinct process
boundaries. The generic helper has optional NFS-script download, firmware and
remote VNC/tunnel paths. The existing BSD workflow selects amd64, `sync: no`,
`copyback: false`, cache disabled and no debug/VNC request. These selections bound
the intended entry; this source-only review does not prove every optional path
unreachable, install their assets or admit a general anyvm invocation.

## Hosted verification ordering is insufficient for first execution

Both pinned action entrypoints download the helper and invoke `python3` to boot
the VM. Core's workflow subsequently invokes `native-evidence.py execute`, whose
`ANYVM_SHA` check runs after that initial action execution. The checked bytes
match today, but this is **post-execution verification**. It cannot protect the
first launch against a substituted future release asset or earlier host changes.
Pinned action source alone does not pin its externally downloaded executable
before execution. Historical hosted evidence retains its actual scope.

No workflow/pin change or hosted dispatch is included here. Before any future
hosted resumption, a separately reviewed mechanism must verify the exact helper
and other executed delegated artifacts before their first execution, collect the
actual host interpreter/startup graph, and prove ordering with a deliberately
wrong asset. A later post-launch hash check cannot pass that oracle. Keep billable
execution opt-in and deferred in this work. The proposed local upkeep profile
does not invoke anyvm or the hosted action.

## Guest preparation distinction and next review

`bsd-native-prepare.sh` installs FreeBSD Python 3.14/Git or OpenBSD Python 3.13/Git
after base updates; `native-evidence.py` then executes a guest Python controller.
That full native product suite needs its own exact guest interpreter/artifact/
import/advisory disposition. The earlier host review cannot supply it. Conformance
Linux CLI image/guest Python/AWS CLI bundle and vendor pip metadata rebuild
provenance retain their unrefreshed limits.

For the narrower M2 catalog fixture, the proposed BU01–BU10 profile uses a host
controller, guest base/pkg inspection, existing admitted PostgreSQL archives and
separately admitted Go helpers. It removes unused inherited tooling only after
complete dependency/dry-run reconciliation. The
[pkg-delete manual](https://man.freebsd.org/cgi/man.cgi?query=pkg-delete&sektion=8)
documents dependent removal, and the
[pkg-audit manual](https://man.freebsd.org/cgi/man.cgi?query=pkg-audit&sektion=8&format=html)
documents whole installed-package auditing and database fetching. Package audit
is not a base/unowned-code safety proof. Expat cannot be deleted if the protected
closure requires it; its replacement then needs artifact admission.

The dated Python 3.12.14/Expat 2.8.4 findings, October 10 remove/reinstall results,
October 12 SQL evidence, earlier source retrieval failures and all skipped/native-null
claims remain authoritative for their exact candidates. This proposal does not
declare them repaired. Required foundation/links/lint/tool fixtures/secrets are
source checks only. Maintainer review of the combined upkeep and Test Design
precedes implementation; exact installed native binaries/ABI/budgets and actual
native receipts still precede catalog qualification. Core #76 remains open.
