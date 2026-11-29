# Bounded durable restart source composition

This continues the adopted [worker](database-worker-contract-v1.md),
[control transaction](durable-control-transactions-v1.md), identity, audit,
endpoint, key and time contracts toward the provision/restart workflow. It
changes no persistent schema, grant, key format or native acceptance. Refs
[Core #112](https://github.com/gonz0w/aervium-core/issues/112),
[#114](https://github.com/gonz0w/aervium-core/issues/114) and
[#111](https://github.com/gonz0w/aervium-core/issues/111).

## Connected source path

The fixed writer route discovers the immutable environment ID using the account
ID from held configuration. It locks the account anchor before reading authority,
validates the compiled manifest, and commits the exact binding. Discovery does
not create an account or admit a database. Subsequent commands must match it.

`LoadState` locks the anchor first and loads all eighteen fixed relations, with
foreign-context and exact relation-count checks before completion. It validates
retained object/wrapping histories, generation floors, live principals, policy and
trust bindings, credential/session metadata and envelopes, audit pairing/export
state, endpoint lifetime/certificate history and active material. Normal restart
never seeds a missing bootstrap user or renews a session's original expiry.
Every decision still needs its own locked authoritative reload; a detached
startup snapshot cannot authorize later API requests.

History uses bounded pages and compact indices. Raw policy documents, historical
ARNs, audit records and retired certificate DER are discarded as their pages are
validated. Audit sequence and event-ID passes retain constant history memory;
there is no new audit retention quota or pruning. Finite startup may refuse an
unfinished history scan. Product RSS and database behavior remain unqualified.

## Fixed worker transactions and transport

Private worker protocol version3 rejects versions1/2. Existing Ready/Checked/
Closed framing remains eight bytes and the dedicated advisory guard keeps its
original cumulative wire limits. A new `T` command admits only fixed registration,
time advancement, attempt reservation, state loading or writer binding discovery.
No caller SQL, role, DSN, key material, plaintext or accepted-catalog flag exists.

Each transaction consumes two of the original64 checks, before and after its
fixed work; the counter is never replenished. The original guard, outer state
connection and shared sequential bookkeeping connection use three of the four
allowed slots. The exporter/reconciliation slot remains reserved. Auxiliary
connections and their partial failures belong to the original child before dial.
No reconnect, retry, secondary cancellation dial or unknown-outcome repair exists.

Each compiled statement has an exact column name/OID/text-format/null/width,
row-count, command-tag and transaction-status profile. A complete frame is
checked before pgx's background reader can retain it. Message body is at most
540672 bytes, rows at most4097 and a statement result at most16MiB. Send is at
most1MiB per statement. Counts reset only under the original joined read/write
phase locks and after a complete previous profile; uncertainty refuses. These
new auxiliary profiles do not enlarge the guard or disposable fixture budgets.

Hydration uses ordered, canonical typed records rather than one large snapshot:
at most1404 records, each at most65536 bytes, at most64MiB payload total. Length,
sequence, type, context, canonical encoding, admitted quotas and terminal counts
are checked before completion. Raw policy text is not reconstructed from its AST.
Neither record decoding nor a positive SQL commit grants key/time/custody or
readiness authority. Failure suppresses payload; commit uncertainty stays sticky.

Startup retains its original at-most60-second lifetime; every SQL dependency
uses at most5 seconds of its remaining time. No expired dependency borrows a new
rollback budget. Parent source checks, exact acknowledgements, output markers,
original child/pipe joins and lock-last cleanup remain separate obligations.

## Finite parent private material and time

The private writer constructor composes its original retained prefix, discovers
the binding, loads state, opens the already held writer key file and confirms an
independent current watermark before typed private material admission. Local and
committed clock floors use exact wall seconds/nanoseconds; observed regression is
sticky. The same observation's monotonic component remains private for elapsed
time only. No returned time pair is a transferable decision permission.

Credential envelopes and active CA/leaf/cursor material open only inside custody,
under original credentials, descriptor/byte revalidation and current time. The
parent uses the narrow active-material verifier; it does not fabricate historical
rows or reconstruct opaque database validation state. Private keys and cursor
material have no public accessor, signer, callback or listener consumer. Terminal
failure drops private references and retains uncertain original cleanup roots.

Private one-use sealing source binds the same owner/context, selected database key
and separately confirmed reservation, then fresh confirmed time and held-source
checks. Shared copies burn together immediately before the one random-nonce AEAD
call. The nil nonce is required by Go's `NewGCMWithRandomNonce`, which generates
the nonce internally; a narrow local G407 annotation documents this API fact.
No caller nonce, refund, retry, raw key/ring export or public Seal API is added.
This lower source path has no product caller: an original locked outer transaction
and freshly reloaded authorization must be connected before any mutation can use
it. The null native constructor gate remains closed independently.

These are source checks, not native syscall-interruption or private-crypto proof.
Existing original holder operations remain joined even if a syscall blocks;
deadline/cancellation does not certify completion. Actual crypto execution and
positive private-open qualification were not performed.

## Product gates and open design boundary

The native catalog baseline is still null. Compiled admission refuses before
transaction execution; no test-supplied value can bypass it. There is no enabled
durable command, listener, provisioned account or claimed restart acceptance.
Atomic initial state/audit creation, durable key publication and real database,
certificate/private-open, native ownership and public API acceptance remain open.

The existing finite owner cannot silently become a steady service or renew its
64-check allowance. A proposed service ownership phase must be separately
admitted before command composition can serve indefinitely: retain the same
original credentials, descriptors, keys, locks and worker across bounded startup,
running and one bounded shutdown; give each new operation at most5 seconds and
capture the single shutdown lease while the owner is still live. This paragraph
is a recommendation, not an adopted lifetime extension or execution permission.
It also requires an explicit decision about service protocol accounting: the
finite worker's lifetime-wide64 checks cannot be silently reset. The recommended
service phase would use fixed, bounded per-operation protocol epochs on the same
original worker, with no new epoch after uncertainty. The current finite worker
and its limits stay unchanged pending that decision.

The [focused validation scope](../../testing/M2-durable-restart-composition.md)
distinguishes inspected pure source checks from all unrun acceptance gates.

The subsequent [finite atomic provision source](fresh-provision-source-v1.md) adds fixed initial state/audit creation and protocol4 staged routing. The earlier protocol3 restart checkpoint/build remains preserved evidence; neither source checkpoint supplies native or product acceptance.
