# M2 durable runtime read source checks

The inspected selectors in this slice are `TestRuntimeReadPure`,
`TestDurableRuntimePure`, `TestDurableQueryPure`, `TestDurableCommandPure`, `TestDurableStartPure`,
`TestControlPureInspectFresh`, `TestTransactionPureInspectFresh` and the existing
narrow `TestFreshPureReadbackBindsExactPreparedBytes`.

They use private fake sessions, literal public identity metadata, bounded codec
bytes and fake serializer results. They cover original account-lock retention,
no premature COMMIT, exact audit INSERT → counter UPDATE → COMMIT ordering,
unknown/late commit knowledge, invalid referenced identity/time, no renewed
expired lease, terminal no-replay, fixed binding-only inspection, all 17 nonempty
relation refusals and pre-acquisition null command/handler gates.

The SQL audit completion test deliberately stages a private fake loaded state;
it is not a full positive cryptographic hydration fixture. TLS endpoint completion is tested
only with a private staged fake session: it commits without schema audit and
cannot be reused for STS completion. The signer join latch, single captured stop
deadline and admission latch are checked with counters/channels/public metadata,
not a running TLS handshake or HTTP server. Query serialization
uses a fixed public request ID and fake reader directly; it does not run SigV4,
HMAC, credential parsers, entropy generation, typed private opens, X509 creation
or parsing, public ECDSA parsing/encoding, actual SQL, native custody, product
children, OS signal registration or listeners. Real
verification/private material paths are source-reviewed and **UNRUN**.

Host vet/staticcheck/gosec and FreeBSD test compilation/builds are source checks.
Crossbuilt tests, worker and command artifacts are never executed. Required
aggregate/native/integration/publication gates remain held; passing these
selectors cannot waive them or close the durable release/Console workflow gates.
