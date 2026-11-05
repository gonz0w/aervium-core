# M1 rejected-mutation state checks

Approved scope: [Core M1 operation contract](https://github.com/gonz0w/aervium-core/blob/a83f4b1c7cf8f358a104180371dcd2b34b26a2f6/docs/milestones/M1-compatibility-identity/operation-scope.md)
and TDD IAM-USER-001, IAM-KEY-001, IAM-POLICY-002, IAM-ROLE-001 and
IAM-ATOMIC-001. Rejections must preserve existing state. The currently declared direct IAM
mutation-rejection cases in the primary SDK workflows combine the complete
developer error predicate with immediate
public reads of known users, roles, keys and policies. Expected fields come from
prior successful public calls and submitted policy text, not Core internals.

## Exact case coverage

| Existing case | Public state required after rejection |
| --- | --- |
| `invalid-user-name` | One complete account-wide ListUsers page before and after rejection contains exactly the same ordered User fields; the baseline must contain the independently known User exactly once |
| `duplicate-user` | GetUser returns all five original User fields, with unsupported decoded fields absent |
| `policy-self-escalation-denied` | Complete policy list contains only `read`; retrieved name/text equals the submitted read policy, so no escalation policy appears |
| `malformed-replacement-rejected` | Complete policy names and exact read policy text remain unchanged; the separate existing permission-effect case still runs |
| `delete-missing-user-policy` | The remaining `read` policy inventory/text, original User fields and single Active key metadata survive a repeated deletion of `deny` |
| `two-key-limit` | Complete ordered list contains exactly both known Active keys with unchanged names, IDs and creation dates |
| `delete-conflict` | Original User fields, both known Active key metadata records, complete `read` policy inventory and exact text all survive |
| `invalid-key-status` | The legitimately disabled first key remains Inactive and the second remains Active; all other metadata and full membership/order stay unchanged |
| `delete-missing-key` | The remaining rotation key retains every known metadata field and Active status, with no other key or marker |
| `unsupported-create-field-rejected` | Raw rejection envelope remains required; GetUser for the proposed new name returns complete NoSuchEntity, and the original User fields survive |
| `delete-missing-user` | GetUser still returns complete NoSuchEntity and the unique run prefix has an empty, unmarked complete User list before recreation |
| `invalid-role-name` | One complete account-wide ListRoles page before and after rejection contains exactly the same ordered Role fields; the baseline must contain the independently known Role exactly once |
| `duplicate-role` | All original Role fields survive, including immutable ID, creation date, description, duration and decoded submitted trust |
| `wildcard-trust-rejected`, `cross-account-trust-rejected`, `unknown-user-trust-rejected`, `service-trust-rejected` | Proposed role name remains absent via complete NoSuchEntity; the existing modeled Role and trust remain unchanged |
| `unsupported-role-policy-rejected` | Complete `read`, `second` policy names and both submitted texts survive; the separate live-session permission-effect case still runs |
| `invalid-trust-replacement-rejected` | All original non-trust Role fields survive, and decoded trust equals the latest legitimate conditional replacement, rather than the original create-time trust; the separate AssumeRole effect case still runs |
| `delete-missing-role-policy` | All modeled Role fields and latest legitimate trust survive, with an empty, unmarked complete policy inventory after cleanup |
| `delete-missing-role` | The deleted peer remains absent via complete NoSuchEntity; a complete run-prefix role list contains exactly the surviving recreated Role with every creation field unchanged |
| `role-delete-conflict` | Latest legitimate trust and all other Role fields survive, along with complete `read`, `second`, `user-read` policy names and exact submitted text |

These are twenty-two existing report cases, with forty-six additional bounded
SDK reads on the passing combined path. The six follow-up cases add fourteen
reads to the previously reviewed sixteen-case/thirty-two-read checkpoint. They
allocate no resources. Lists must have
exact known membership/order, false IsTruncated and absent Marker; truncated or
marked output cannot conceal additional or missing objects. Policy retrieval
requires successful URL decoding and exact name/text equality. Key comparisons
sort a copy of known creation records by ID, apply the expected current status
without modifying those records, and compare every metadata field. Role trust is
checked against submitted current text independently of its encoded spelling;
all other fields must match creation. Failed follow-up reads fail the case.

Invalid-name inventory snapshots each use exactly one ListUsers/ListRoles call
with MaxItems=1000, no Marker and no PathPrefix, so an allocation at an unexpected
path also changes the observed membership. Both snapshots must be complete;
missing or duplicate known objects, true IsTruncated or any Marker reject the
baseline. No paginator, retry or response-driven reads are added. The passing
isolated fixture has two users at the user snapshot and one role at the role
snapshot. Unrelated writes between those requests would fail equality; this is
not a simultaneous-write stress scenario. Snapshots stay in memory.

All successful reads use the primary success-envelope guard and pinned official
SDK; error checks retain their documented [decoding limits](M1-operation-traceability.md).
Generated values, policy text and credentials stay in memory. No private store,
clock or operator count substitutes for public compatibility assertions.

## Regression and execution

`mutation_state_test.go` rejects added/lost/reordered keys, status/name/ID/date
changes, incomplete lists, changed policy inventories, corrupted role fields and
trust, and failed SDK follow-up reads. Additional inventory regressions reject
missing/partial/duplicate known baselines, changed known identities, role
allocation/deletion/order changes and corrupted surviving role fields. It also checks that expected creation
records and the caller's key order remain unchanged. Existing field regressions
cover User and retrieved policy name/text corruption. Synthetic SDK error reads
use an in-memory transport; the real process uses loopback TLS and public APIs.

```sh
sh tools/go.sh test -race ./internal/probe -run '^TestRejectedMutation' -count=1
make go-build
python3 tools/run-local-probe.py --roles --diagnostics --server /absolute/reviewed/aervium-dev
```

The combined real-Core SDK/operator/private-audit workload passes all 180 cases
with the same ordered IDs/names/schema and dependency pins. Public cleanup,
shutdown and protected fixture removal must pass before the runner publishes
success. Separate reset/isolation/recovery reports and performance clients are
unchanged; no mutation or resource count is added by these reads.

## Acceptance limits

This is focused observable-state preservation for the listed cases, not proof of
all rejected inputs, concurrent atomicity, hidden allocations, STS session-count
preservation or all unrelated account state. All currently declared direct IAM
mutation-rejection cases in the primary workflows now have focused public state
checks. Additional validation combinations, future mutation cases, STS rejection
allocations and operator failure scenarios remain separate. Core's audit/cancellation/randomness/quota race tests remain
separate component evidence. Live AWS differences are unobserved.

Final reviewed-candidate native SDK/operator, eleven-target extended fuzz,
CLI/dependency/workflow, separately authorized bounded reference and release
artifact gates remain open. Historical records keep their exact source commits;
these checks do not refresh them. Dedicated amd64 performance stays deferred.
M1 and C1/C2 acceptance remain open.
