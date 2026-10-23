# Separate root installation entry — decision proposal

Status: APPROVED FOR SOURCE IMPLEMENTATION by the maintainer's explicit approval
of the separate installer source design. The selected explicit command below is
being integrated; actual installation, credentials, privilege/security effects,
root helpers, child/database/native execution, deployment and publication remain
excluded. This approval does not satisfy native acceptance. Core #111/#112/#114.

## Selected source choice

The approved source design selects a separate explicit `aervium-ctl install --config <path>` source
contract. It would install the already admitted fixed v1 schema into the selected
existing private PostgreSQL database, using the independently verified original
root-to-existing-postgres route. Installation remains separate from first-account
provision, start and status; none gains implicit CREATE/REVOKE/repair behavior.

The alternative is NO: retain external operator-managed database/schema
installation, with a separately qualified immutable SQL artifact and explicit
handoff verification. Provision/start/status would keep refusing a missing or
incompatible installation. That leaves an external preparation step in the first
usable install-to-restart workflow instead of making schema installation a product
command.

## Approved narrow source contract

- Require the selected database, four application SQL roles, OS identities,
  authentication route, private directories and lock objects to exist and pass
  their separate qualification. Create no OS or SQL role, database, auth map or
  security configuration; no password/DSN/role/source/force/repair override.
- Require stopped-writer exclusive environment/target/advisory ownership and the
  admitted native profile. Use at most the original guard plus one fixed installer
  connection, within the existing four-connection maximum and original action/
  five-second SQL-attempt bounds. Missing native admission refuses before effects.
- Refuse any pre-existing application installation/unknown object or incompatible
  creator/default authority. No DROP, overwrite, migration, automatic retry or
  partial-install repair. Status remains the separate compatibility inspection.
- Execute only compiled, source-bound installation statements from the adopted
  schema/creator/default/grant contracts. Actual storage/executor creators,
  temporary CREATE and final revocations occur in one explicit transaction, with
  exact final complete catalog/ACL/manifest verification before positive COMMIT.
  No runtime grant expansion or supplied SQL file is admitted.
- Create no wrapping key, account/bootstrap state, operational credential, endpoint
  key/certificate or bootstrap profile; never start a listener or service.
- Return fixed redacted structured success only after known COMMIT and positive
  original cleanup. Distinguish rejected/no-commit, rollback-confirmed and unknown
  commit/cleanup outcomes; no raw server error, private linkage or credential output.
  A failure retains partial evidence and ownership when cleanup is uncertain.
  Recovery is an explicit operator inspection/restore decision, never a replay.

The implementation supplies the exact CLI/result/error and fixed installation
transaction/test mapping while preserving existing contracts and controls. It
does not approve any actual root helper, SQL/child execution, credential effect,
publication, deployment or release. The native catalog/profile and real installation
acceptance must still pass independently. Other already adopted catalog/source
work can continue without waiting for this decision.
