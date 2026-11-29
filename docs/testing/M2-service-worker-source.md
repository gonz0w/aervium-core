# Sustained worker source validation

The [worker source](../milestones/M2-bootstrap-control-plane/service-worker-source-v1.md)
uses real fixed routing, original connection ownership, transport framing and
phase-aware SQL bounds. Pure tests use only supplied byte readers, counters,
fake sessions and phase clocks. They do not connect pgx, open sockets/files,
capture credentials, execute native operations, launch workers/children, generate
keys/certificates or perform cryptography.

Coverage includes literal P/E/J/S commands and exact acknowledgements; writer-only
metadata and default null admission;66 successive epochs on the same fake
transport; no reset under an in-flight original read or failed profile; guard
framing before driver prefetch; captured acknowledgement bounds after idle;
and reuse of one original fake SQL controller after its captured startup bound,
with idle SQL refusal and independently fixed epoch/dependency deadlines.

These checks do not qualify the complete native worker/parent shutdown joins,
actual PostgreSQL/driver prefetch, cancellation and cleanup, private material,
TLS/profile publication, public APIs, sustained service or RSS. Cross-built test
executables are never run. Existing aggregate/full-test/CI and publication holds
remain; no operational or successor fixture is performed for this source batch.
