# M2 protected-role process-owner source review

Date: 2026-10-12. Scope: proposed design under
[Core #233](https://github.com/gonz0w/aervium-core/issues/233), schema gate #110.
Base: merged Core PR #232, `56b53864e2b940fcc08037b056dbbab4a39ea33d`.
Authority: [process-owner proposal](../milestones/M2-bootstrap-control-plane/catalog-role-process-owner-v1.md),
[planned PO01–PO12](../milestones/M2-bootstrap-control-plane/catalog-role-process-owner-test-design-v1.md)
and admitted backend/BK design. [Machine-readable review](M2-catalog-role-process-owner-review-2026-10-12.json).
No launcher/Owner, process case, observer, SQL or native run is included here.

## Primary-source findings

Re-download the already-admitted official Go 1.27.2 Darwin arm64 archive and
verify SHA-256 `76812b213b1b2302c978d28fa52fa92d541704b9e7d9d5db8002c50e4018c4c5`.
Seven inspected Unix process/pipe/deadline sources match that archive byte-for-byte
against the local toolchain. The receipt records exact source hashes. This reviews
shared Unix source; it is not a FreeBSD syscall trace or new toolchain admission.

`os/exec` passes supplied *os.File streams directly to the child. Its Wait joins
copying loops only when it created them; directly supplied file pipes require
separate parent-reader ownership and joins. Its descriptor cleanup lists do not
adopt the caller's three supplied files. A successful Start requires one Wait;
a nil Wait alone cannot prove pipe EOF or parent reader completion.

WaitDelay can force closure of exec-owned copying pipes; it does not prove an
inherited writer disappeared. Earlier process/exit errors may mask copying errors.
The Unix stdin-copy path may ignore EPIPE after ordinary process completion.
Consequently this owner uses explicitly owned file pipes and records independent
write/close, stdout/stderr EOF and reader results, with one Wait result. No existing
helper executor, cleanup reserve or WaitDelay behavior is changed by this review.

The existing Session Close sends C, consumes closed/EOF and then calls Owner.Finish.
The merged worker requires C followed by command EOF before rollback/close, so the
owner must close its command writer at C rather than defer that close until Wait.
Its absolute launch deadline cannot replace the parent's original monotonic
cancellation bound. The current protocol has no causal command nonce; receipt
ordering tests must claim observed local receive/commit order, not an unknowable
remote-byte arrival instant. No new message keys or command format are proposed.

The existing native identity lifetime uses strong shutdown retention for unjoined
resources and discarded-owner GC. That provides a reviewed scheduling precedent,
not executable/peer/server authority for this worker. The proposed fixture lease
adds the separate controller, backend and observer obligations; no synthetic
release closure or worker marker can satisfy them.

## Candidate bindings and limits

The unchanged reviewed worker artifact at the previous audit location is checked
against its merged receipt: FreeBSD/amd64 CGO-disabled binary SHA-256
`c47d209f1d8f1ba9e21348a7b3db9caed0f26fea6e0ea08163d9d537007fb603`,
length 14,323,979 bytes. The proposal fixes that exact first installed candidate,
not a newly measured native binary or a source-to-binary rebuild performed here.
The previous PR's successful exact-head CI produced the same three artifact hashes;
that evidence remains historical. No current advisory scan is inferred from it.

The proposed installed path/0555 policy, root-owned source custody, independent
pipe joins, private registry and supervisor/controller handoff need implementation
and native review. Path execution under trusted root custody plus pre/post checks
is explicitly not fexecve or an atomic executed-inode proof against malicious root.
The native controller bridge and privileged observer remain separately reviewed
implementation work; no ordinary peer gets administrator credentials or a callback
that manufactures absence. Existing admitted caps/deadlines/connection counts stay
unchanged. PO01–PO12 are all planned and map back to BK rather than replace it.

Thirty-four protected code/test/module/query/fixture/receipt/tooling files compare
unchanged to merged base, including the entire worker template and builder,
mapper/wire/Session production, product module and prior evidence. Exact B00 and
R00–R03 bytes and source inventory's null native baseline stay unchanged. The
proposal adds no executable, dependency, action, service or native installation.

An initial audit precondition expected the pin version without its existing `go`
prefix and stopped before download/review. Correcting that comparison uses the
unchanged `go1.27.2` pin; no checksum or tool version is relaxed. The retained audit
records the failed precondition separately from final archive/source comparison.
Historical worker G602, native SQL expectations and Python/expat failures/skips
remain in their original receipts.

## Verification and remaining gates

Run `make check lint test secrets`: foundation/content/link checks, shell/Actions
lint, all 68 existing tooling regressions and redacted secrets scanning. Verify
cached checker binary/archive metadata against the unchanged pins. This docs-only
candidate selects the existing foundation profile; Go/fuzz/worker qualification
is not repeated. Exact signed-head CI is recorded in the PR after completion.

Only this bounded design issue can close after maintainer admission. Next is a
private portable supervision engine with real host child/pipe fault tests; fixed
native source/peer launch and controller bridge, privileged observer and native
matrix remain separate. Native entry requires inherited builder upkeep/#76 before
VM reuse. No full PO/BK/RS/C/M/catalog, runtime/startup/public/operator/release gate
closes; AWS comparison and dedicated native AMD64 performance stay deferred.
