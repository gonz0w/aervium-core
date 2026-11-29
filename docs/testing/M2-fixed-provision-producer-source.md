# Fixed producer source validation

Base: signed reviewed `59a4e7018da3609fd7967ba28966aa25554e581c`.
The [connected producer source](../milestones/M2-bootstrap-control-plane/fixed-provision-producer-source-v1.md)
implements actual intended production generation, custody, IPC, SQL sequencing,
private use and publication calls behind the compiled false native gate.

Selected tests use only literal public metadata, fake operation/session boundaries
and opaque byte arrays. They do not generate keys/certificates/credentials, parse
or use credentials/profiles, perform private crypto, open fixtures, capture kernel
credentials, start helpers/workers/listeners or execute SQL. Positive fake stages
prove ordering/refusal decisions only, never actual Seal/COMMIT/native authority.

Coverage includes exact pre-key17-relation inspection and unknown completion;
same original parent/child preflight before registration; fixed whole stage order;
every failed stage withholding profile; exact reservations and confirmed time;
foreign commit metadata; missing consumption; ticket-copy single consumption;
cleanup uncertainty; no original attempt replay; finite cap preservation; null
activation before effects; public certificate template/UTC/identifier metadata;
and generation phase refusals before entropy or credential operations.

Independent review found and corrected two product issues: direct value-owned
atomic ticket flags permitted duplicate consumption through a copy, and private
Seal/post-commit validation initially inherited only the lifetime-wide60-second
bound. Tickets now share their original state and private dependencies capture
one at-most5-second bound, with explicit wall checks before further calls. Unknown
cleanup is preserved on every constructor/error path. Pure regression checks cover
the ticket copy; real crypto/native deadline interruption remains unqualified.
Initial source compilation, narrowing/static diagnostics and red test logs remain
in the local task receipts; no historical containment/evidence reset occurred.

Source-only host/FreeBSD quality, vulnerability scans, foundation/link/lint/secrets,
focused inspected pure race selections and unexecuted test cross-builds are recorded
against the final signed candidate in its local receipt. These do not replace any
required native, complete positive certificate/private-open, RSS, API/Console or
provision/start/restart acceptance gate. The consumed C0 demo is not rerun; all
aggregate/PR/CI and operational holds remain.

The [protocol6 worker build manifest](M2-connected-provision-runtime-worker-source-build-2026-10-22.json)
binds the new unexecuted FreeBSD/amd64 artifact and all local transitive source
inputs. The parent-only static digest matches that exact artifact. Earlier worker
artifacts/manifests remain unchanged. The [connected runtime checks](M2-durable-runtime-read-source.md)
cover the related held identity, listener-admission and command source path.
