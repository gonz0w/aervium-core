# What a clean SSH transport result can establish

The [installed-entry proposal](../milestones/M2-bootstrap-control-plane/catalog-installed-entry-measurement-proposal-v1.md)
requires independent evidence for the executed command. These portable
controls address LC04, LC05 and LC11 under
[Core #110](https://github.com/gonz0w/aervium-core/issues/110).
They exercise the host transport used for commands. No SSH connection,
guest, database, key transition or new execution mode is involved.

## Exit collision

The [process test](../../tools/tests/test_catalog_builder.py) launches
two local Python programs through the real custody loop. One reads one
byte to check for immediate EOF. The other exits without inspecting input.
The test alone accepts two invented nonzero statuses to compare the results.
Neither value is proposed for SSH or production use.

| Host input | Checks for EOF | Ignores input |
| --- | --- | --- |
| Empty | 7 | 7 |
| One byte | 8 | 7 |

Both empty-input commands produced empty stdout and stderr and joined
successfully. Apart from their sequence numbers the retained command
records were identical. The one-byte control shows that the programs
can behave differently. A status and the two output digests cannot prove
that an entry guard ran. The one-byte case is an offline control only.

## Deadline controls

The [intercepted transport tests](../../tools/tests/test_catalog_collection_builder.py)
use a three-second outer wall and a one-second input bound. Empty input
must close without a write. A half-second launch and quarter-second close
allow the output streams to finish later within the outer wall. If either
launch or close consumes the first second, retain failure and uncertain
cleanup. A confirmed zero exit and natural pipe joins at exactly three
seconds still fail the command. A joined record describes cleanup and
cannot replace the deadline check.

## Decision left open

Require a separately reviewed live observation that connects the owned
session, actual executable and loader to the controller comparison.
Matching filenames, a preflight digest, the empty pipe or a reserved
exit status alone cannot supply this evidence. Withhold entry acceptance
if the observation changes the descriptor layout or cannot distinguish
an unrelated exit. These tests make no installed or native claim.
