# Getting started with Aervium

Choose any of these exercises. The first two read the checkout without
starting a service. The third runs a temporary IAM and STS environment.

Use a checkout of [aervium-core](https://github.com/gonz0w/aervium-core).
It already includes Console and Conformance. Run commands from the directory
containing `.go-version`, `console/` and `conformance/`. The examples use a
POSIX shell and the Python version in [`.python-version`](../.python-version).

## Follow a caller identity request

Find out what an SDK client learns about its current identity. This exercise
uses a recorded example, so you need no keys, network access or running server.

1. Find `GetCallerIdentity` in the [operation table](milestones/M1-compatibility-identity/operation-scope.md#exact-request-subset).
   The client supplies no operation-specific fields. The signed request
   identifies the caller. The response includes `Account`, `UserId` and `Arn`.
2. Find the same operation in the [independent SDK cases](../conformance/docs/testing/M1-operation-traceability.md#all-23-operations).
   The probe checks the identity reported by the service. An identity response
   alone grants no permission to list users.
3. Read one case from the [October 9, 2026 demonstration](../conformance/docs/testing/M1-patched-host-smoke-2026-10-09.json).

   ```sh
   python3 -B - <<'PY'
   import json
   from pathlib import Path

   path = Path("conformance/docs/testing/M1-patched-host-smoke-2026-10-09.json")
   report = json.loads(path.read_text())
   case = next(c for c in report["case_outcomes"] if c["id"] == "STS-IDENTITY-001")
   print(report["recorded_on"], case["name"], case["passed"])
   PY
   ```

   Expect `2026-10-09 official-sdk-post True`. This is a historical result
   for the binaries named in the report. Run the demo below to test your own
   build. If the file is missing, check the working directory and revision.

## Check the durable installer offline

Compare the proposed database installation steps with the reviewed declarations.
Only Python's standard library is required. The command makes no database
connection and changes no files.

1. Check `python3 --version` against [the pin](../.python-version).
2. Run the checker.

   ```sh
   python3 -B tools/check-schema-plan.py
   ```

3. Look for these two lines.

   ```text
   M2 v1 source matches: 5 schemas, 22 declarations, 150 installer steps.
   No SQL executed. Native catalog qualification remains open.
   ```

If a mismatch names a file, step or tag, check `git status --short` and
compare your changes with the [reviewed plan](milestones/M2-bootstrap-control-plane/schema-install-source-v1.md#check-the-installer-offline).
Keep local changes intact. Do not update a receipt just to make the check pass.
A successful comparison says nothing about an installed database.

## Check bootstrap inputs

With the [Core Go tools prepared](engineering/development.md), run this
example from the repository root. The checker reads a proposed configuration
from standard input and compares its IDs with synthetic public account files.

```sh
sh tools/go.sh run ./tools/bootstrap-check --inventory tools/bootstrap-check/testdata \
  < docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json
```

Expected standard output

```text
offline config=passed targets=8 provision_request=passed inventory=passed
```

Omit `--inventory tools/bootstrap-check/testdata` to check only the
[configuration](milestones/M2-bootstrap-control-plane/config-target-contract-v1.md),
eight disjoint directory paths and the derived provisioning request.
The last field then reads `inventory=skipped`. The command rejects environment
variables beginning with uppercase `PG`. Run it in a clean shell if needed.

To try a failure, change the writer UID in a copy of the example to 20005.
The configuration alone passes, but the inventory check reports a mismatch
and exits nonzero. Compare the configured UIDs and GIDs with the primary and
supplementary memberships in your fixtures.

Use a trusted, stable directory containing synthetic `passwd.example`,
`group.example` and `nsswitch.conf.example` files like the
[included set](../tools/bootstrap-check/testdata). Keep real account files,
keys and profiles out of this exercise. The checker never opens configured
targets, queries host accounts, connects to PostgreSQL or provisions anything.
Native ownership, filesystem aliases and actual account lookup still need
separate verification.

### Diagnose an interrupted first provision

Use a detached synthetic observation to see where the first installer
attempt stopped. Run this from the repository root.

```sh
sh tools/go.sh run ./tools/bootstrap-check --inventory tools/bootstrap-check/testdata \
  --observe tools/bootstrap-check/testdata/provision.example \
  < docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json
```

The example adds `observation=complete-profile` to the usual output.
Change `profile=complete` to `profile=absent` in a copy and point `--observe`
at that copy. The checker reports `offline observation=committed-undelivered`
on standard error and exits 1. Keep the existing state intact. A missing
profile never authorizes another provisioning attempt.

Use only synthetic metadata. The checker never reads the actual key or
profile. See [observation fields and outcomes](testing/M2-operator-protocol.md#first-provision-observations)
for the other states and their limits.

### Compare an isolated restore layout

Before planning a restore, including recovery after an incompatible upgrade,
keep the source configuration on standard input and pass a detached copy of
the proposed target configuration as a regular file in a trusted directory.

```sh
sh tools/go.sh run ./tools/bootstrap-check --inventory tools/bootstrap-check/testdata \
  --restore-target tools/bootstrap-check/testdata/restore-target.example.json \
  < docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json
```

Success adds `restore_account=matched lexical_pairs=64`. Both configurations
must pass the same input checks. Omit the inventory option if they do not
share a synthetic account inventory. The comparison requires the same account
ID and checks each of eight source directories against every target directory.
Equal paths and paths nested in either direction fail. For example, placing
the new database under the original backup directory reports
`restore target database-data overlaps source backup`.

This checks path spellings only. Keep the stopped source and original backup
intact. The [recovery requirements](milestones/M2-bootstrap-control-plane/backup-manifest-v1.md)
still require native isolation, an empty target, verified provenance and fresh
authority before restart.

## Run the local identity demo

Use this operator exercise on an [approved development host](policy/execution.md#current-execution-boundary)
with the [Core and Conformance tools prepared](engineering/development.md).
Allow local HTTPS loopback connections and space for two builds. The build may
download pinned modules. The probe itself uses the local service only.

1. Build the developer server and the independent client. These commands
   replace the two named development binaries in their respective `bin/`
   directories.

   ```sh
   make go-build
   (cd conformance && sh tools/go.sh build -trimpath -o bin/identity-probe ./cmd/identity-probe)
   ```

2. Run the probe. It starts a fresh single-account server on two temporary
   loopback ports. It creates and removes test identities, checks role
   sessions, then stops the server and verifies cleanup. No AWS credentials
   are needed. Keep temporary credential files private.

   ```sh
   python3 -B conformance/tools/run-local-probe.py --roles --diagnostics --server ./bin/aervium-dev
   ```

3. Check for exit status zero and `"passed": true` at the top level of the
   JSON report. The `cases` array records individual checks. The operator
   diagnostics also cover listener health and audit output.

If a binary is missing, rerun step 1 and check both build results. If a case
fails, keep the case ID, the command and `git rev-parse HEAD`. If the server
failed to start or shut down cleanly, follow the [fixture cleanup instructions](testing/developer-identity-probe.md#build-and-start)
before another run. Never include a credential bundle or raw audit output in
an issue. See [Conformance](../conformance/README.md) for the other probes.
