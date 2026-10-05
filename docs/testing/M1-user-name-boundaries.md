# M1 user-name model boundaries

The approved [operation contract](../milestones/M1-compatibility-identity/operation-scope.md)
requires model validation before state changes. The pinned IAM model at commit
`a0767ac42e279dfc8b311564c33436f8abfd3031`, recorded in
[artifacts.json](../research/M1-compatibility-identity/artifacts.json), has SHA256
`c1f74d3eda269e4fa2f00b57d57ed19c0e0a6d7fc7c70d4e351e319d178430f9`.

`CreateUser.UserName` uses `userNameType`: 1–64 characters. The other ten scoped
UserName inputs use `existingUserNameType`: 1–128 characters. Both accept ASCII
letters/digits and `_+=,.@-`. Omitted optional fields keep their existing caller
default; present empty fields fail validation.

The ten existing-name operations are GetUser, DeleteUser, CreateAccessKey,
ListAccessKeys, UpdateAccessKey, DeleteAccessKey, PutUserPolicy, GetUserPolicy,
ListUserPolicies and DeleteUserPolicy. Admitting a 65–128-character target does
not allow creation of a longer user. Such a target cannot exist in this slice:
the bootstrap administrator gets NoSuchEntity/404, while an ordinary caller
allowed only its own exact user ARN gets AccessDenied/403. Validation still
rejects 129 characters and malformed names before authorization or lookup.
These are local developer error expectations; live AWS error-order equivalence
remains deferred.

`TestExistingUserNameModelBounds` exercises all ten operations at 1, 64, 65 and
128 characters, plus empty, 129-character, space and non-ASCII rejections, under
both callers. Requests carry otherwise valid key/policy fields. Every rejection
preserves complete public users, key metadata, policy names/text, credential
bindings and aggregate counts, consumes no randomness and invokes no mutation
admission. Creation still rejects 65, 128 and 129 characters without allocation.
`TestCreateUserValidNameBounds` proves one/64-character creation, every allowed
punctuation character, full read stability, case-insensitive duplicate rejection
and deletion.

The regression fails before the fix in all forty 65/128-character caller/operation
combinations against main `be0ad5326dc224b24007ce1f2c4879dba59177a3`, then passes
with the fix. Foundation and full local Go quality checks pass, including race,
security tools, all eight bounded existing fuzz targets and BSD cross-builds.
The independent companion Conformance controls also fail against that unchanged
main binary and pass with the fixed developer process: all 180 existing SDK,
operator and private-audit cases pass with unchanged ordered IDs/names. Exact
reviewed heads and paired race evidence are recorded in the PRs. This is local
developer evidence, not a refresh of historical native or extended-fuzz sources.

This fixes the previous blanket 64-character validation. It changes no stored
state format, quotas, dependencies or supported operations. Restarting the
ephemeral developer process remains the reset/rollback boundary. Final native,
reference and release-candidate acceptance remain separate gates.
