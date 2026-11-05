# Parallel role wire fixtures — 2026-10-07

The shared `testRoleRejectionWireAndPreservation` fixture already ran its
`update-trust-documents` cases in parallel. Required role-policy inputs,
role-name bounds, policy-name bounds and policy-document rejections used
sequential cases. These matrices repeatedly exercise independent scripted SDK
sequences and final state verification; their elapsed time contributes to the
local native package budget.

All five modes now use `t.Parallel()`. Each case creates its own copied step
sequence, request index, cancellation context, HTTP transport and SDK clients.
Shared plans, role metadata and original policy text are read-only. The pinned
Go wrapper keeps its existing four workers. Source comparison confirms that
scenario generation, ordered request bounds, response mutations, signer/token
predicates, caller cancellation and fresh 20-second final-verification contexts
are byte-identical; only the conditional around `t.Parallel()` changes.

A focused host race run executes all five declared parent tests and **4,570
passing terminal outcomes**, with no failure or skip. The package completes in
127.384 seconds. This is regression evidence for concurrency, not a benchmark
or native acceptance. Every scenario remains required; no test is sampled,
removed or replaced by cached passing evidence.

Full ordinary coverage is retained in the required PR lane. Local QEMU native
qualification and exact final-candidate evidence remain separate. AWS reference,
dedicated AMD64 performance and M1/C1/C2 acceptance remain open.
