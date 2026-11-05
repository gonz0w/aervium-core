# Foreign cursor isolation across independent fixtures

Approved scope: Core design PR #4, IAM-PAGE-001 / IAM-ISOLATION-001.
Tracking: [Conformance #18](https://github.com/gonz0w/aervium-conformance/issues/18).

`checkForeignCursorIsolation` strengthens the two public-state-unchanged cases
inside each [independent-fixture pair](fixture-isolation.md). Existing foreign
ListUsers/ListRoles cases remain. This helper adds ListAccessKeys,
ListUserPolicies and ListRolePolicies, completing all five scoped list families
in both directions for different-account and same-account processes.
The report still contains 181 distinct IAM-ISOLATION-001 cases. A helper failure,
including restoration failure, makes both enclosing state cases fail.

## Public walk and preservation

Both processes deliberately use `isolation-user`, `isolation-role`, `read` and
`z-foreign-cursor`. Equal accounts therefore also have equal target ARNs.
Independent immutable IDs, key allocations, held sessions, endpoints and cursor
secrets remain distinct. The helper forwards each actual foreign opaque marker
unchanged to the local bootstrap SDK client, with the same explicit target and
MaxItems 1. Each of the six cross-process continuations must return complete
ValidationError/400 SDK metadata; transport/TLS failures cannot pass.

Each side starts with complete known source user/role/key fields and the retained
session. Before any writes, both sides must pass their original public baseline
and prove the two temporary policy names absent with NoSuchEntity/404. Ownership
is registered only after both sides' proofs. Setup allocates one extra source
key per side and puts two temporary compact policies, each denying only its own
policy-edit operation. It grants no permissions, allocates no user/role/session
and never changes the original key, `read` policies or trust. Both keys remain
Active. The key ID must differ from both fixtures' source/bootstrap/session IDs
and any already validated extra key. Both key ordering possibilities are valid.

After each side's acknowledged setup group, after each foreign rejection on
**both** sides, and after each side's three successful own continuations, public
reads require:

- Original user/role ID and ARN inventories, exact original trust and `read`
  documents, and the expected original/extra key ID/status inventory.
- Complete known source user and role fields, including original dates, default
  duration and optional-field relationships; complete original/extra key metadata.
- Exact current user/role policy names and decoded document text.
- Complete original source and held-session STS identities, using their actual
  credentials and retained token against the owning process.

The source user/role/key fields are checked separately from the older global
snapshot. This does not add complete bootstrap/peer field or bootstrap-policy
preservation claims. Successful own continuations must return the known higher
key or temporary policy name, with IsTruncated false and no Marker. Marker bytes
are never decoded, synthesized, logged or retried.

## Ownership and bounded restoration

A fresh 20-second background finalizer always attempts cleanup on **both** sides.
It deletes only an extra key whose complete allocation response was validated,
deletes both proven-absent temporary names, independently proves both policies
absent, and requires the original baseline and both original identities usable.
An earlier deletion, absence or preservation failure cannot skip peer cleanup.
No original policy/key/trust repair writes occur.

A lost or malformed key response leaves that allocation unowned. The helper
never discovers and adopts an unknown ID for deletion: public restoration must
detect residue and retain failure, and the enclosing operator process teardown
removes the fixture. Proven-absent policy names are registered before puts, so a
lost put acknowledgement cannot abandon an owned name. Caller cancellation cannot
cancel the independent finalizer. Reports remain redacted booleans.

Passing execution is bounded at **370 public calls per pair**: 34 original
baseline/absence reads; 46 setup/preservation/first-page calls; 250 foreign
rejections, bilateral preservation and own continuations; 40 final cleanup and
restoration calls. Both account configurations therefore add 740 calls and four
key allocations across the isolation run; there are at most two keys per source
user. No AWS calls, CLI execution or dependency changes occur.

## Independent validation and evidence limits

`TestForeignCursorIsolationSDKSequence` uses a literal 370-request wire oracle
with distinct endpoints, signers, session tokens and opaque markers. It verifies
four successful account/order combinations, losses at every request, caller
cancellation after ownership, accepted/wrong-code/wrong-status/wrong-header
rejections, key-ID aliases, malformed/lost committed allocations, corrupted
preservation fields and invalid first/final pages. Exact request bounds include
the existing six-call snapshot behavior and independent cleanup on both sides.
Preflight guards cover invalid fixtures on either side without public requests.

The local operator run passes all 181 cases against reviewed Core
`ce4e3918435d71a95add7929a708a74ed37ffb43` on macOS ARM64 with pinned Go 1.27.1.
The review PR records its exact Conformance source and required CI results.
This is additional local source coverage. Historical native/fuzz pairs retain
their recorded scope; final-candidate native BSD, extended fuzz, CLI, reference
and dedicated performance acceptance remain separate. Same-account rejection
here proves independent developer fixture isolation, not AWS cross-account
pagination equivalence or C1/C2 compatibility.
