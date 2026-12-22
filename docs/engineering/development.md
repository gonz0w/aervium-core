# Prepare a development checkout

Use this guide to build the local identity demo or run the source checks for a
pull request. A single checkout contains three Go modules. Run every command
below at the repository root.

## Prerequisites

- Use an approved development host with Git, a POSIX shell, Make and Python
  with `venv` and pip. Check `python3 --version` against [the Python pin](../../.python-version).
- The [tool archives](../../tools/pins.json) and [Go archives](../../tools/go-artifacts.json)
  overlap on **macOS arm64** and **Linux amd64**. A matching archive does
  not establish runtime support. Use [the execution policy](../policy/execution.md)
  for host and target OS requirements.
- Allow outbound downloads for the first setup and Go module builds. Check
  [cache and free space requirements](storage.md) before starting. The
  wrappers use the [repository Go version](../../.go-version).
- If you only want to read a recorded identity result or check the schema,
  [start with Python alone](../getting-started.md).

## Prepare the tools

1. Verify the checkout. Expect `console/go.mod` and `conformance/go.mod`
   alongside the root module in the output.

   ```sh
   git rev-parse --show-toplevel
   git ls-files go.mod console/go.mod conformance/go.mod
   ```

2. For the [identity demo](../getting-started.md#run-the-local-identity-demo),
   install just the two Go toolchains. Each command checks an existing local
   installation or downloads and verifies a pinned archive in that module's
   ignored `.tools/` directory.

   ```sh
   make go-toolchain
   make -C conformance go-toolchain
   ```

   Check the versions with `sh tools/go.sh version` and
   `(cd conformance && sh tools/go.sh version)`. If you only need the demo,
   return to its build step.

3. For repository checks, prepare all three components. You can skip step 2
   when starting here. These commands download pinned tools and create
   component-local virtual environments. The Console's `tools` target
   includes its Go toolchain.

   ```sh
   make tools go-tools
   make -C console tools
   make -C conformance tools go-tools
   ```

4. Run the combined source checks. They visit Core, Console and Conformance
   in order. Expect a zero exit status after the final component.

   ```sh
   make monorepo-source
   ```

5. If contributing, first check for an existing hook configuration.
   `git config --get core.hooksPath` prints the selected path or exits with
   status 1 when unset. **The next command sets the hook path for this
   checkout.** Resolve any conflict with existing hooks before proceeding.

   ```sh
   make hooks
   git config --get core.hooksPath
   ```

   Expect `.githooks`. Install hooks only from the root.

## If a check stops

| Symptom | Next step |
| --- | --- |
| No reviewed binary for a target | Compare the OS and architecture with both archive inventories. Use a host with reviewed binaries. |
| Download or checksum failure | Check network access and the expected artifact. Stop on a mismatch and report the tool and version. Keep verification enabled. |
| Missing cached tool | Rerun the setup for the component named by Make. Use that module's own `.tools/` directory. |
| Storage preflight failure | Follow the [storage guide](storage.md#retention-and-cleanup) before retrying. Preserve caches and evidence in use. |
| A component fails | Fix the first failing check and repeat the aggregate. Components after the failure have no result yet. |

The [verification guide](local-ci.md) describes `make monorepo-precommit`
and the full integration route. The full route runs code, subprocesses and
network-dependent checks. It needs an appropriate executor. See
[contributing](../../CONTRIBUTING.md) for the review and sign-off steps.
