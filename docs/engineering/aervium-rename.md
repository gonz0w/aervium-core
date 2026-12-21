# Aervium project rename

BSD Cloud became Aervium before the [source consolidation](../program/REPOSITORY_STRATEGY.md).
For new development use [one aervium-core checkout](development.md).
The names and transition procedures below describe the earlier rename.
Use [combined verification](local-ci.md) for current checks.

| Previous name | Current name |
| --- | --- |
| `bsdcloud-core` | `aervium-core` |
| `bsdcloud-conformance` | `aervium-conformance` |
| `bsdcloud-console` | `aervium-console` |
| Developer command `bsdcloud-dev` | `aervium-dev` |
| Go module `github.com/gonz0w/bsdcloud-core` | `github.com/gonz0w/aervium-core` |
| Go module `github.com/gonz0w/bsdcloud-conformance` | `github.com/gonz0w/aervium-conformance` |

This is a project rename, not a new service, milestone completion or expanded
AWS compatibility claim. The IAM/STS wire contract, test IDs, report schemas,
dependency versions and security controls retain their existing meaning.

## Developer checkouts and commands during the rename

Update existing clone remotes to the corresponding current name, for example:

```sh
git remote set-url origin https://github.com/gonz0w/aervium-core.git
```

Rebuild from a reviewed renamed checkout with `make go-build`, then run
`bin/aervium-dev`. The old `cmd/bsdcloud-dev` source path is replaced by
`cmd/aervium-dev`; scripts that name the old binary must update their explicit
path. Already-built executables retain their original source and build metadata.
Do not attribute previous qualification to a newly built renamed executable.

Existing local directory names can remain in place. On the maintainer workspace,
the `aervium-*` sibling aliases point to the existing `bsdcloud-*` checkouts so
current runbook paths work without moving private evidence, caches or registered
Git worktrees. A fresh clone may use the new directory name directly.

## Historical CI and private checkout transition

The self-hosted runner label is `aervium-local`. During the transition, existing
runners retain `bsdcloud-local` as well so older reviewed branches remain
executable. The runner manager recognizes each existing pre-rename local state
directory; it does not register a second runner merely because the project name
changed. New registrations request both labels. Ambiguous old/new state fails
instead of selecting an unrelated listener.

The local cache accepts only the six explicit old/new repository names under
`gonz0w`. Each pair maps to the same repository boundary. It reuses that repo's
existing OS/architecture/Python-scoped cache when present, otherwise creates an
`aervium` cache. It never reuses a sibling repository's cache. Tool/archive and
module verification remain in the existing bootstraps.

The optional native hosted workflow checks out `gonz0w/aervium-core` directly.
It accepts `AERVIUM_CORE_READ_TOKEN`, falling back to the existing
`BSDCLOUD_CORE_READ_TOKEN`. The fallback keeps the saved fine-grained token in
use without copying or printing it. No new secret is required for this rename.
The workflow remains manual with paid execution disabled by default.

The native runner can build either the new developer source command or the
original command in an exact earlier upgrade baseline. It does not rewrite that
baseline's source. Missing or ambiguous command layouts reject.

## Historical names that stay

Dated evidence, research snapshots, JSON receipts, candidate/source/binary
digests and original BSD-3-Clause copyright notices retain their original bytes.
The public synthetic SigV4 fixture hosts `iam.bsdcloud.test` and
`sts.bsdcloud.test` also remain fixed: they are signed inputs, not deployed DNS
names. The independent vector generator retains those hosts so regeneration is
still deterministic. Project branding is not a reason to alter a test signature
or weaken its exact secret-scanner allowlist.

GitHub redirects existing repository, issue and PR links after a rename;
Git remote operations also redirect. Calls to actions hosted in a renamed
repository are an exception, so active checkout configuration uses current
names directly. See the [GitHub rename documentation](https://docs.github.com/en/repositories/creating-and-managing-repositories/renaming-a-repository).
Do not create new repositories under the old names, which would remove those
redirects.

[M1 development acceptance](https://github.com/gonz0w/aervium-core/issues/1) preceded release qualification. AWS-specific work
and dedicated native AMD64 performance stay deferred under the existing
maintainer decisions.
