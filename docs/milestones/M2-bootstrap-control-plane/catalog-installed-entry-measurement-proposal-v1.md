# Installed controller entry measurement proposal

Draft for [Core #110](https://github.com/gonz0w/aervium-core/issues/110).
Review against M2-STATE-002, M2-UPGRADE-002, M2-OPS-002 and M2-BUDGET-001,
[LC03–LC05 and LC11](catalog-installed-fixture-custody-v1.md),
[their test design](catalog-installed-fixture-custody-test-design-v1.md)
and [builder upkeep](../../engineering/native-builder-upkeep-v1.md).
This draft requests design review only. No implementation, execution,
runtime change, installed admission or retry is authorized.

## Decision for review

Measure the fixed controller's own entry on a disposable guest by deliberately
withholding admission. Send zero input bytes and clean EOF on the restricted
channel. Propose one reserved nonzero exit for a verified entry followed by
this exact refusal. Keep both output streams empty. A collection caller
already rejects all nonzero exits. Keep the existing six-field admission
grammar unchanged. Empty input must always be invalid for collection.

The current binary returns a generic failure and cannot demonstrate a
successful entry by its status. A test binary, a matching package set or
an ordinary exit 1 cannot resolve that ambiguity. The proposed change would
require a new signed source and exact build review before use. No proof
transfers to a relinked controller, even when only an embedded profile changes.

## Exclude database access by construction

1. Review a dedicated internal phase of the existing campaign and builder.
   Require its own reviewed fixed controller and harness receipts, independent
   of full collection. Never set the host collection profile or change the
   compiled collection gate to run this experiment. Do not call collection
   setup, which runs initdb and a foreground server before key transition.
2. Keep the approved original image, disposable guest, package graph, audit,
   restricted networking, host binding and cleanup obligations. Resolve the
   [runtime version discrepancy](../../testing/M2-catalog-runtime-review-2026-12-27.md)
   before selecting any preparation inputs. Descriptor-only approval cannot
   authorize this stage. Reject package scripts that could start a service.
3. Stage just the verified full controller at the fixed qualification path.
   Do not install a launch bundle, seed, live target, cluster or role tools.
   Refuse pre-existing fixture paths and any uncertainty about service
   absence. Do not run SQL, create operator credentials, or deliver a
   database or collection admission frame.
4. Retain the original host key and joined setup transports. Check the
   disposable root account, group reset, public shell record, base executables,
   session helpers, loader and effective policy. Use the approved forced
   command unchanged. Require actual denial of the retired setup key before
   the single restricted invocation. Do not reconnect for diagnostics.

## Proposed controller observation

Use the same executable, launch path, arguments, environment, pipe setup,
absolute deadlines and one self-only snapshot as the collection controller.
Compare against the [source hypothesis](../../testing/M2-controller-admission-2026-12-27.md)
before any new file, logging, goroutine or observation channel is introduced.
Keep the table private. A detached row conveys no authority to use or close
a descriptor. Check live credentials, kernel path and jail status, and verify
the actual owned standard streams and their close-on-exec flags independently.
Do not infer them from the exported file status bits.

Distinguish clean EOF before any byte in the existing bounded reader. Do not
perform a lookahead read or consume part of the normal frame in another
parser. A short read, zero progress, read error, cancellation, expired
deadline, nonempty input or uncertain close cannot produce the reserved
status. Return that status only on a complete comparison and positive local
cleanup. No output frame, input selector, new environment variable, command
option, file token or caller-selected digest is permitted. No refusal can
continue to installed source acquisition, server launch or helper dispatch.

The independent host must reject a status alone. Require strict host
authentication, original endpoint and transport, zero writes, clean EOF
on both outputs, bounded actual Wait, unchanged inputs and independent
confirmation of the executable chain. SSH failure, signal, shell failure,
an unrelated process returning the same status, or a missing observation
must leave the result unqualified. Review the exact nonzero status against
all intermediate programs before implementation.

## Evidence and limits

| Evidence | Required check | Failure to inject offline |
| --- | --- | --- |
| Source | Verify signed ancestry, exact inputs, compiler, modules, licenses, review and two offline builds | Replace one helper, build receipt or loader mapping |
| SSH | Compare the [package inventory](../../testing/M2-installed-entry-review-2026-12-27.md) and effective policy against the live chain | Simulate alternate shell, retired key success or proxy exit collision |
| Descriptors | Compare exact ordered types and flags with no fallback | Move the queue, add a jail row, drop nonblocking, attach a terminal |
| Admission | Keep existing frame handling and intentional empty refusal disjoint | Send one byte, delayed EOF, valid frame, malformed frame or no-progress read |
| Time | Original first second for capture and input, 30 seconds total from host launch, no renewal | Exhaust the first second before parsing, delay Wait or cleanup |
| Teardown | Confirm all transport and reader joins, sole reap, endpoint refusal, key removal and unchanged inputs | Suppress one join or leave ownership uncertain |

Under the existing campaign, one prospective attempt would have a 7,200 s
outer limit, work cutoff at 6,900 s, worker cleanup cutoff at 7,170 s and
the original remaining outer proof budget. Preserve the 4 GiB per-file
limit and observed 6 GiB / 512-entry scratch bounds. A missed deadline
fails the attempt. Retain uncertain cleanup and do not retry.

Only release a sanitized entry observation after independent teardown.
Keep raw process, environment, key and descriptor data private. Even a
successful result would leave full frame admission, peer entry, loader
coverage beyond observed files, PostgreSQL runtime review, two independent
installations, catalog equivalence and operator comparison outstanding.

## Portable refusal controls

A temporary Go test overlay against signed tree
`f7cf6e76788769be434cd06adc312f89a280fdbf` exercised the existing
[reader](../../../internal/catalogprocess/full_controller.go) on the host.
Use a 30-second outer context, original one-second input deadline and
a valid six-field canonical frame with a 20-second host limit. The 297-byte
frame included LF. The same valid frame passed before and after 305 negative
cases. The negative cases include all 297 proper prefixes and eight additional
checks, with intentional overlap at empty input. These were empty input, NUL,
LF, no progress, immediate error, one byte with unexpected EOF, a complete
frame followed by unexpected EOF and a trailing NUL. Each required an error
and a zero admission object. Late-input tests are in the
[deadline review](../../testing/M2-controller-admission-2026-12-27.md).

These results establish the current refusal behavior only. Before any
change, move the controls into the reviewed test set. For the proposal,
require the distinct nonzero disposition exclusively for a clean first
EOF with all entry and cleanup predicates established. Even that case
must still return an admission error. Test all other inputs with and
without a matching entry. Keep the normal valid collection path separate.

## Candidate continuity

First collect only provisional evidence on a separately reviewed,
collection-disabled build. If that evidence supports later adoption of
a compiled profile, require a second independent review of the resulting
binary. Repeat the entry measurement on that exact final binary while
the host still withholds all collection inputs. Require the retained
binary and signed source digest to match at collection. Only the host
decision may change after the final measurement. No rebuild, observed
digest substitution or reuse of the first result is permitted. Neither
an initial nor a repeat run is requested here.

## Unresolved before implementation

- Select a reviewed way to bind actual SSH helper execution and loaded
  objects to the owned invocation without adding descriptors, a tracing
  vnode or a persistent privileged service. The package graph alone
  cannot establish that mapping. If no such observation is available,
  report the gap and stop.
- Review the two-build sequence above, including the separation of
  measurement and collection authority. Confirm that the compiled
  expectation binds a source-derived profile with no dependence on the
  resulting binary hash, avoiding a self-referential build.
- Agree the source-derived queue slot, inherited directory assumptions
  and independent controls before observing the guest. Do not learn a
  whitelist from the first execution. Require separate owner authorization
  for the exact candidate, observer, exposure, cleanup and time limits.
