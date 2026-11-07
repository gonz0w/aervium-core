# Agent task context for aervium-console

Read root AGENTS.md and PROJECT.md before component instructions. This packet's
local command paths resolve from `console`. Root `make monorepo-source`,
`make monorepo-precommit` and execution-gated `make monorepo-full` cover all three
modules. Install only root hooks; retain each module path, Console API-only and
independent Conformance assertions. Local commands below do not qualify the
combined candidate. Historical source/native evidence keeps its original scope.

Use the [shared compact task packet](https://github.com/gonz0w/suite-standards/blob/e9653b677a3b295d5a7c2d507f86cdc3805bd94e/docs/task-packets.md)
from immutable Suite-Standards revision `e9653b677a3b295d5a7c2d507f86cdc3805bd94e`.
This advisory pointer leaves existing standards manifests/pins and stronger local
instructions, reviews and acceptance gates unchanged.

## Local path and command index

- Scope the packet to `cmd/`, `internal/`, `tools/tests/`, `docs/testing.md`. Read the applicable
  instructions and relevant design sections; do not load all sibling documentation.
- Run commands from this repository root using the pinned development tools.
  The authoritative foundation command is `make check lint test secrets`; see `Makefile`,
  `README.md` and `CONTRIBUTING.md` for setup and required final checks.
- `make test` includes `go-check`; use the Core public API contract and existing `make go-race go-fuzz` where applicable.
- Source/Go/template checks do not establish browser/accessibility or actual FreeBSD/OpenBSD integration acceptance.

Naming a command does not authorize native effects, downloads, credentials or
retries. Record exact commands actually run, tested base/head/tree, outcomes and
remaining blocked/not-run gates. Keep dirty work, active owners and failed evidence
intact; a focused source check does not replace a required final gate.
