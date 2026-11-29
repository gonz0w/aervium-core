# Sustained writer worker source

This source implements the approved same-worker service phases. It supplies no
native admission, credential, key, SQL authorization or readiness capability.
Compiled native catalog activation remains false. Installer and finite writer
requests retain their original at-most60-second and lifetime64-check limits.

Private protocol5 adds a fixed writer-only `ServiceRequest`. Root/installer
requests cannot select this route; versions1–4 refuse. Startup owns the same
guard, outer and shared bookkeeping sessions before promotion. No later dial,
reconnect, replacement connection, role, SQL or environment selector is added.

| Command | Fixed metadata | Scheduling result |
| --- | --- | --- |
| P | No payload | After a final original guard check and complete idle original sessions, promote startup to running idle |
| E | Big-endian uint64 next epoch and int64 absolute Unix-nanosecond deadline | Admit exactly the next epoch, at most5 seconds; reset the joined original guard budget to64 checks |
| J | Big-endian uint64 matching active epoch | Final original guard check, then end the positively completed epoch and enter idle |
| S | Big-endian int64 absolute Unix-nanosecond deadline | Capture the single at-most5-second shutdown interval while originally live and idle |
| C + EOF | Existing close command | Join auxiliaries, release original guard last, confirm original close framing |

Every phase acknowledgement is exactly8 bytes: AESP, version1, action byte, two
zero bytes. P/J retain their captured acknowledgement write deadline even after
the phase becomes idle. Only a positive acknowledgement clears the idle input
deadline; the next E/S bounds both original pipes. Partial E/S metadata also has a
fixed bounded read interval. Idle permits only E/S; stopping permits only C.
V consumes one check and T two within each epoch. J itself consumes one final
check. Invalid order, exhaustion, expired bounds, failed framing or uncertain
original work never obtains a new epoch or shutdown budget.

The original stable phase context remains attached to guard and auxiliaries.
Every SQL dependency captures its own fixed remaining deadline. Idle admits no
SQL; the finite controller's old startup timestamp cannot terminate a later
valid epoch or extend an expired dependency. The original environment deadline
is retained for startup-only parser/dial admission, and promotion requires both
auxiliaries already open.

Service guard frames are validated below pgx's background reader. Epoch counters
reset only while original read/write locks can be acquired without waiting and
complete unfailed frames are consumed. A pending read, unsolicited prefetch,
failed query, source change or partial transition refuses and poisons the same
phase. Socket idle deadlines clear only after joined positive transitions;
active calls remain bound to the original epoch. This is not a proof of native
syscall interruption, driver background completion or server cleanup.

The [pure validation scope](../../testing/M2-service-worker-source.md) records the
source-only limits. Real database, worker/native/crypto/product execution and
RSS qualification remain unrun. The four historical Conformance retirement
uncertainties continue to hold aggregate checks, CI and publication.
