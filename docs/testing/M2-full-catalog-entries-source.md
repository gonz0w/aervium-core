# Complete installed catalog executable source checkpoint

The [controller source contract](../milestones/M2-bootstrap-control-plane/catalog-full-controller-source-v1.md)
and [peer entries](../milestones/M2-bootstrap-control-plane/catalog-full-peer-entry-source-v1.md)
connect the original foreground PostgreSQL owner, fixed native controller,
owners and observers to both complete catalog candidates.

## Installed role pairs and controller output, January 1, 2027

Signed source `bc2c3e2e8edd51c90e2ea48a5240fb80cac590df` includes the
[installed role checks](M2-postgresql-18.7-role-review.md) and
[deterministic deadline tests](M2-controller-admission-2026-12-27.md).
Two independent offline builds agreed on all
[211 entry inputs](M2-full-catalog-entries-source-build-2027-01-01-output.json)
and [73 worker inputs](M2-full-catalog-qualifier-worker-source-build-2027-01-01-output.json).
The observer module adds `installed_role_profile_test.go` and updates
`full_controller_test.go`. All four executable sizes and hashes match
the December 27 refusal receipts.

An earlier controller-only check rejected the stale observer inventory.
Its first descriptor comparison also missed the role test added by #518.
The combined [descriptor build](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
now includes both new role tests, for 215 inputs. Of the previous 213,
the controller test, worker test and observer preparation script changed.
The new catalogprocess test changes the generated test main. Two fresh
builds agreed on the generated main and the 10,249,236-byte
test executable with SHA-256
`555b5ba2c111ce9f99c9b28a825e757c26a31a62cbe3bca511c6597dca00dd69`.

No FreeBSD binary ran. Historical measurements do not qualify this build.
The signed source must remain an ancestor at measurement time. A squash
requires rebinding the receipts before use. The entry profile, native
baseline and execution remain unapproved.

## Admission stream controls, December 27, 2026

Signed source `f05e17cb5c6ad45572973917cfb1d05c82b4bdcc` includes
the [refusal test](../../internal/catalogprocess/entry_refusal_test.go)
in the isolated observer module. It exercises every proper prefix of a
valid admission frame, including empty input. It also checks that errors,
stalled reads and trailing data discard any provisional admission. A valid
frame must give the same complete result whether EOF arrives with the last
byte or on the next read. The test uses a simulated clock and in-memory
streams. It establishes no live controller identity or exit convention.

Two independent offline builds with fresh caches agreed on all 210
[entry inputs](M2-full-catalog-entries-source-build-2026-12-27-refusal.json)
and 73 [worker inputs](M2-full-catalog-qualifier-worker-source-build-2026-12-27-refusal.json).
Only the new test was added to the copied inputs. All four executables
matched the earlier December 27 hashes and sizes.

The [descriptor test build](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
includes that extra test and the updated observer builder among 213 inputs.
Its generated test main and binary changed. Both copies were 10,237,214
bytes with SHA-256
`821df017262b09480f8dc46de8d1579af98c6d80e12ebddbf7def25a6bd9a9c1`.
The earlier p8 result applies only to its own candidate. No FreeBSD
binary ran and no profile, native baseline or measurement was admitted.

## Go 1.27.5 source builds, December 27, 2026

The [original admission deadline fix](M2-controller-admission-2026-12-27.md)
changed three controller inputs. The [entry records](M2-full-catalog-entries-source-build-2026-12-27.json)
and [worker record](M2-full-catalog-qualifier-worker-source-build-2026-12-27.json)
bind signed source `6193aea7741c17fce601ddc440761de6943499ab`.
Both offline builds agreed across 209 entry inputs, 73 worker inputs and
all four artifacts. The controller, observer and owner digests changed.
The worker still matches the December 26 build. No entry was executed.

## Go 1.27.5 source builds, December 26, 2026

The [entry records](M2-full-catalog-entries-source-build-2026-12-26.json)
and [worker record](M2-full-catalog-qualifier-worker-source-build-2026-12-26.json)
use signed revision `c3b8e1d54b0d85accf0efae14941211bd1b24c5b`.
Changes to `internal/durableconfig/config.go` and `targets.go` invalidated
the December 13 entry inventory. The new inventory also binds the p8
release test. Two offline builds using the procedure below
agreed on all 209 entry inputs, 73 worker inputs and all four binaries.
The controller, owner and observer hashes changed. The worker still matches
the December 13 fixture used by the installed reader test.

The collection tests compare each inventory to a fresh copy from its builder.
They check for added and removed files as well as changes to recorded bytes.
These compile checks leave the native profile and catalog baseline unset.

## Go 1.27.5 source builds, December 13, 2026

The [three entry builds](M2-full-catalog-entries-source-build-2026-12-13.json)
and [full worker build](M2-full-catalog-qualifier-worker-source-build-2026-12-13.json)
share source revision `81887309d59e8907ac1f8b244d9b18dba7517b4b`.
The observer builder copied 209 inputs and the worker builder copied 73.
All 63 shared inputs matched. Each of the four FreeBSD amd64/v1 binaries
matched byte for byte across two offline builds with fresh copies and caches.

To reproduce the builds, use the pinned Darwin arm64 Go 1.27.5 toolchain and
the cached modules. Set `GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off`
and give each build pass its own empty `GOCACHE`. Run each record's preparation
and build commands from the repository root, substituting a fresh module
directory and a distinct output file per binary. Compare the recorded input
digests, output sizes and SHA-256 values. Do not execute the binaries.

The entry tests copy `internal/databaseworker/testdata/catalog-invented-public.json`.
The collection tool streams this one 4,260,865-byte fixture and checks its
exact path, size and SHA-256 at intake and recheck. Other source files retain
the 4 MiB cap. The catalog message limits remain unchanged.

The collection tool requires a matching Go 1.27.5 pair. Older or mixed records
are rejected. The Go reader independently checks the worker bytes and hash.
The independent entry profile and native baseline remain unset. The held
descriptor candidate still refers to its original source. These builds cannot
substitute for that candidate or authorize a native run.

## October 2026 evidence

Focused tests use invented public metadata, in-memory streams and intercepted
callbacks. They cover original admission/EOF/deadline refusal, exact complete
held inventory and pins, metadata substitutions, two-candidate output withholding,
fixed peer entry refusal and original process-retirement classification. They
do not call native acquisition, open a database/socket, launch children, inspect
live credentials or generate/parse/use private keys. `TestOwnedPostmasterPure`
checks detached literal process/group metadata only.

On Go 1.27.3, controller complete-output passes (0.382s); small controller/peer
tests pass under race (1.194s), as do owned-postmaster pure tests (1.207s).
Host and FreeBSD source vet/static/security checks and compile-only artifacts
are recorded alongside the final reviewed source checkpoint. The initial unused
import, signed-conversion scan findings and earlier failed/nonqualifying native
receipts are retained locally; explicit bounds resolve the conversion findings
without suppressing them.

The [three-entry build receipt](M2-full-catalog-entries-source-build-2026-10-23.json)
records exact copied inputs and FreeBSD amd64/v1 binaries, built with CGO disabled,
trimpath and buildvcs disabled. These artifacts and FreeBSD test binaries were
not executed. Compilation establishes source reproducibility only.

The accepted primitive entry/FD profile and full installed catalog baseline are
still absent. Durable activation remains false. Same-live-lease host/guest
custody, actual loader/process/FD/socket/observer behavior, complete native
catalog acceptance and real install/provision/start/restart remain unqualified.
No required aggregate/CI/publication workflow was launched.
