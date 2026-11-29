# Complete installed catalog executable source checkpoint

The [controller source contract](../milestones/M2-bootstrap-control-plane/catalog-full-controller-source-v1.md)
and [peer entries](../milestones/M2-bootstrap-control-plane/catalog-full-peer-entry-source-v1.md)
connect the original foreground PostgreSQL owner, fixed native controller,
owners and observers to both complete catalog candidates.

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
