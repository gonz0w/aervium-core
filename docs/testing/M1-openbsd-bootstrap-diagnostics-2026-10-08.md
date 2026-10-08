# M1 OpenBSD bootstrap diagnostics — 2026-10-08

The [source-bound receipt](M1-openbsd-bootstrap-diagnostics-2026-10-08.json)
records reviewed Core `eb8e9ba52028d87bfaf0d6b080424bf65370d614` and Conformance
`48d9eeed92d102b1720e6d96160d25b756a34537`. All 540 tracked current/earlier files
match clean Git blobs and the independently prepared guest manifest. The earlier
verified FreeBSD result remains attached to its original pair; it does not
qualify this new exact pair. No passing OpenBSD report was produced.

## Checkpoint and focused findings

The merged persistent-home workspace correction prepares successfully with
115,355,996,160 available bytes. The first checkpoint stops during host
preparation with a public patch-mirror DNS failure marker; the second also stops
in preparation, without an individual command cause. Neither starts product
tests. A third attempt passes patch/package preparation and reboot, then stops
in `guest-foundation-smoke`: other command, exit 1, no timeout and no terminal
test outcomes. That phase label covers more commands than its name suggests.

A focused diagnostic executes the same shell/DCO smoke and Go bootstrap
separately, stopping at the first failure. Shell/DCO smoke passes; its rejected
missing-signature input is an expected negative control. Core Go bootstrap
returns 1 with a DNS failure marker. Go version/module verification/vet and all
product suites are therefore unexecuted in this diagnostic. This observes a
bootstrap lookup failure, without proving that every earlier failure shares
that cause. The original SDK-phase failure remains unclassified.

Separate baseline-only reboot controls retain the expected sole QEMU nameserver
before and after reboot. Both public Go download host lookups and signed patch
index retrieval pass before reboot, after reboot, and after an explicit resolver
reset. Reboot changes the resolver file's exact bytes, but a persistent resolver
defect or a resolver-reset repair is not established. These controls execute no
product source or tests and do not qualify a patched product candidate.

## Diagnostic phase correction

Set `guest-toolchain-bootstrap` immediately after successful shell smoke and
before Go bootstrap/version/module verification/vet. Previously that phase was
assigned and immediately overwritten before either command ran, leaving Go
setup failures mislabeled as shell smoke. The existing phase allowlist and
receipt schema remain unchanged. A regression exercises the actual guest/main
exception path for both failing commands and requires the correct fixed phase,
category and null errno, without exporting private exception arguments.

This correction labels future failures accurately. It does not repair DNS,
retry downloads, change source placement, install a different toolchain, relax
timeouts, or turn failed checkpoints into passes.

## Cleanup and remaining acceptance

Every checkpoint and focused diagnostic VM is removed. Both the compressed
image and expanded baseline hashes are independently reverified unchanged;
no private checkpoint directory remains. Raw Go, SDK and audit output is not
published. The lane keeps four vCPUs, 4096 MiB, the 3600/4500-second Go deadlines
and the 32-MiB report cap. No additional full FreeBSD, CLI or release-fuzz run,
hosted BSD dispatch or live AWS call was made for this investigation.

After maintainer review, use a bounded fresh OpenBSD checkpoint at selected
clean sources and independently verify any passing report. Native qualification
and final candidate client/fuzz/artifact/report acceptance remain open. Revisit
the deferred AWS comparison before M1 closure; dedicated native AMD64
performance remains deferred. This record makes no M1/C1/C2 acceptance claim.
