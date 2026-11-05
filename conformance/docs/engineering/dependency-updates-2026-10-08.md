# Reviewed dependency updates — 2026-10-08

Owner: @gonz0w. These updates replace Dependabot candidates that stopped at the
self-hosted maintainer trust guard before checkout or tests. The guard remains
unchanged: review bot diffs, create a signed owner-authored replacement PR, and
close the superseded bot PR once the replacement is available. Only the maintainer
reviews and merges. Routine CI remains local; hosted BSD execution requires the
existing explicit opt-in.

## Hosted Actions

- `actions/upload-artifact` v7.0.1, commit
  `043fb46d1a93c77aae656e7c1c64a875d1fc6a0a` (MIT).
  [The pinned action metadata](https://github.com/actions/upload-artifact/blob/043fb46d1a93c77aae656e7c1c64a875d1fc6a0a/action.yml)
  uses Node 24. These optional jobs use GitHub's Ubuntu 24.04 runner, which already
  executes our Node 24 checkout action. Explicit `archive: true` retains zipped,
  named artifacts. Exact sanitized JSON paths, hidden-file inclusion, missing-file
  rejection and 30-day retention are retained. No private log/cache directories
  are uploaded. This is an action review, not a successful hosted upload receipt.
- `vmactions/freebsd-vm` v1.5.9, commit
  `c46abacb49f09938ca4e1702d15d836285d694cc` (MIT).
  [The upstream comparison](https://github.com/vmactions/freebsd-vm/compare/v1.5.8...v1.5.9)
  adds an optional prepared-image cache key suffix and patches vendored JavaScript
  dependencies. Our `disable-cache: true` and `sync: no` configuration does not
  enable this feature. The unchanged
  [FreeBSD 15.1 configuration](https://github.com/vmactions/freebsd-vm/blob/c46abacb49f09938ca4e1702d15d836285d694cc/conf/15.1.conf)
  retains builder 2.2.8 and anyvm 0.7.2. Core's evidence action pin advances with
  the workflow. The existing anyvm digest and local QEMU image/archive digests
  remain required. This does not qualify new hosted/native execution.

Both actions retain full commit pins. OpenBSD's action stays at its reviewed
version. Earlier native evidence retains its actual action/module revisions.
Rollback is a reviewed PR restoring the prior pins together with Core's evidence
constant; no automatic deployment or hosted dispatch is part of this change.

## Conformance client patch

Smithy v1.28.2 is a patch to the already adopted official SDK oracle, not a new
architecture or generated IAM/STS model. The root SDK, credentials, IAM and STS
versions stay pinned. See [the dependency review](go-dependencies.md#smithy-runtime-patch--2026-10-08)
and [verified module receipt](smithy-1.28.2-checksums.json). The required module
change receives full CI, including signing vectors, ordinary/race tests, security
analysis, bounded fuzzing and BSD cross-builds. A local public SDK/operator probe
checks the actual updated client against Core. Final-candidate native and extended
fuzz acceptance remain separate; earlier qualification is not relabeled.
